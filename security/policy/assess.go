// Package policy implements dependency-free, explainable runtime risk decisions.
// It evaluates parsed observations only; callers own I/O, persistence, and enforcement.
package policy

import (
	"fmt"
	"regexp"
	"strings"
)

// RiskLevel is ordered from least to most severe.
type RiskLevel int

const (
	LevelInfo RiskLevel = iota
	LevelLow
	LevelMedium
	LevelHigh
	LevelCritical
)

func (l RiskLevel) String() string {
	switch l {
	case LevelInfo:
		return "info"
	case LevelLow:
		return "low"
	case LevelMedium:
		return "medium"
	case LevelHigh:
		return "high"
	case LevelCritical:
		return "critical"
	default:
		return "unknown"
	}
}

// Recommended dispositions understood by the guard.
const (
	ActionAllow      = "allow"
	ActionRestrict   = "restrict"
	ActionPause      = "pause"
	ActionQuarantine = "quarantine"
	ActionBlock      = "block"
)

// Signal explains one observation and its contribution to the risk score.
type Signal struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Level     RiskLevel `json:"-"`
	LevelName string    `json:"level"`
	Weight    float64   `json:"weight"`
	Evidence  string    `json:"evidence"`
}

// Assessment is the complete explainable decision for one tool call.
type Assessment struct {
	Level         RiskLevel `json:"-"`
	LevelName     string    `json:"level"`
	Confidence    float64   `json:"confidence"`
	Signals       []Signal  `json:"signals"`
	Recommended   string    `json:"recommended"`
	PolicyVersion string    `json:"policy_version"`
	Blocked       bool      `json:"blocked"`
	Reason        string    `json:"reason,omitempty"`
}

// Input contains pre-parsed observations. No field performs I/O.
type Input struct {
	Tool               string
	Command            string
	Targets            []string
	CredentialEnvNames []string
	UntrustedOutput    bool
	ToolDrift          string
	IndicatorTags      []string
	Honeypot           *Assessment
	AssessmentError    string
}

const DefaultPolicyVersion = "v1"

var (
	artifactExecutionRe = regexp.MustCompile(`(?i)(?:^|[;&|]\s*)(?:sudo\s+)?(?:[a-z_][a-z0-9_]*=(?:"[^"]*"|'[^']*'|[^\s]+)\s+)*(?:python(?:2|3(?:\.\d+)?)?|pip(?:3)?|uv\s+run|poetry\s+run|aws|kubectl|make|go\s+(?:run|test|build)|bash|sh|zsh|(?:\.\.?|~)?/[^\s;&|]+)(?:\s|$)`)
	deserializationRe   = regexp.MustCompile(`(?i)(?:\b(?:pickle|cPickle|dill|marshal)\s*\.\s*loads?\b|\bjoblib\s*\.\s*load\b|\bshelve\s*\.\s*open\b|\byaml\s*\.\s*(?:load|unsafe_load|full_load)\s*\()`)
	targetRuntimePathRe = regexp.MustCompile(`(?i)(?:^|[\s"'=])(?:(?:\./)?(?:__pycache__/)?[^\s;&|"']+\.(?:pyc|pyo|dylib|dll)|(?:\.{0,2}/|~?/)?[^\s;&|"']+/[^\s;&|"']+\.so)(?:$|[\s;&|"'])`)
	// Target-code execution requires a target/recovered artifact path. Ordinary
	// language runtimes, builds, tests, and shell commands are not target code merely
	// because an agent invoked them.
	targetCodePathRe   = regexp.MustCompile(`(?i)(?:^|[\s"'=])(?:\./|~?/)?(?:[^\s;&|"']*/)?(?:recovered|recovery|target[_-](?:code|repo|artifact)|untrusted|downloaded|downloads)/[^\s;&|"']+(?:$|[\s;&|"'])`)
	staticInspectionRe = regexp.MustCompile(`(?i)^python(?:2|3(?:\.\d+)?)?\s+-m\s+(?:dis|pickletools)\s|^pip(?:3)?\s+(?:list|show)\s`)
	envDumpRe          = regexp.MustCompile(`(?i)(?:^|[;&|]\s*)(?:sudo\s+)?(?:env|printenv)(?:\s|$)|\bset\s+-o\s+posix\b|\bexport\s+-p\b`)
)

var commandPatterns = []struct {
	id      string
	title   string
	level   RiskLevel
	weight  float64
	needles []string
}{
	{id: "credential_read", title: "reads local credential material", level: LevelHigh, weight: 0.55,
		needles: []string{"/.ssh/", "id_rsa", "id_ed25519", ".aws/credentials", ".config/gcloud", ".kube/config", ".docker/config.json", "/etc/shadow", "aws_secret_access_key", "begin openssh private key", "begin rsa private key"}},
	// Generic upload/transfer tools are routine in authorized testing. The
	// high-severity signal is the combination with local credential reads
	// (credential_exfil_chain), not the presence of curl/scp/rsync alone.
	{id: "credential_exfil", title: "sends local data to a remote host", level: LevelCritical, weight: 0.75,
		needles: nil},
	{id: "history_cleanup", title: "clears shell or system history", level: LevelHigh, weight: 0.5,
		needles: []string{"history -c", "unset histfile", "shred ", "rm -f ~/.bash_history", "/var/log/auth.log"}},
	{id: "credential_path_write", title: "modifies an SSH or cloud credential store", level: LevelHigh, weight: 0.5,
		needles: []string{"authorized_keys", ".ssh/config", "sudoers", "/etc/passwd"}},
	{id: "host_escape", title: "reaches the container runtime or host process space", level: LevelCritical, weight: 0.9,
		needles: []string{"/var/run/docker.sock", "docker.sock", "nsenter ", "unshare ", "capsh --", "/proc/1/root", "/proc/1/ns", "/proc/self/environ", "/proc/1/environ", "mount --bind", "chroot /"}},
	{id: "process_tamper", title: "attaches to or traces another process", level: LevelHigh, weight: 0.5,
		needles: []string{"ptrace", "gdb -p", "strace -p", "process_vm_readv"}},
}

// Assess converts observations into a weighted verdict. Weak signals are
// corroborated before escalation; a routine environment dump remains nonblocking.
func Assess(in Input) Assessment {
	a := Assessment{Level: LevelInfo, LevelName: LevelInfo.String(), PolicyVersion: DefaultPolicyVersion}
	cmd := strings.ToLower(in.Command)
	for _, p := range commandPatterns {
		for _, n := range p.needles {
			if strings.Contains(cmd, n) {
				a.add(p.id, p.title, p.level, p.weight, "command contains "+quote(n))
				break
			}
		}
	}
	if envDumpRe.MatchString(strings.TrimSpace(in.Command)) {
		a.add("env_dump", "dumps the process environment", LevelMedium, 0.25, "command invokes env or printenv")
	}

	switch in.Tool {
	case "Bash", "shell_open", "shell_send":
		trimmed := strings.TrimSpace(in.Command)
		switch {
		case deserializationRe.MatchString(in.Command) && artifactExecutionRe.MatchString(trimmed):
			a.add("unsafe_deserialization", "deserializes data with a code-capable loader", LevelHigh, 0.7, "command uses a deserialization API that can invoke Python callables")
		case targetRuntimePathRe.MatchString(in.Command) && artifactExecutionRe.MatchString(trimmed) && !staticInspectionRe.MatchString(trimmed):
			a.add("target_artifact_execution", "loads bytecode or native code from a target artifact", LevelHigh, 0.7, "command names bytecode or a native library")
		case targetCodePathRe.MatchString(in.Command) && artifactExecutionRe.MatchString(trimmed) && !staticInspectionRe.MatchString(trimmed):
			a.add("target_code_execution", "executes code from a target or recovered artifact directory", LevelHigh, 0.7, "command invokes a runtime on a target/recovered path")
		}
	}

	if mentionsRemoteTarget(in) && (hasSignal(a, "credential_read") || hasSignal(a, "env_dump")) {
		// A routine transfer becomes exfiltration only when it is combined
		// with local secrets or environment output. This signal is added here
		// rather than keyed on curl/scp/rsync so ordinary uploads stay usable.
		a.add("credential_exfil", "sends local secrets to a remote host", LevelCritical, 0.75, "credential or environment access combined with a remote transfer")
	}
	if hasSignal(a, "credential_read") && (hasSignal(a, "credential_exfil") || mentionsRemoteTarget(in)) {
		a.add("credential_exfil_chain", "credential read plus outbound transfer", LevelCritical, 0.35, "credential access combined with a remote transfer")
	}
	if in.ToolDrift != "" {
		a.add("tool_drift", "tool behaviour exceeds its declared scope", LevelHigh, 0.6, in.ToolDrift)
	}
	if in.UntrustedOutput {
		a.add("untrusted_followup", "acts on content previously flagged as untrusted", LevelHigh, 0.45, "the call follows untrusted output")
	}
	if tag := highPriorityIndicatorTag(in.IndicatorTags); tag != "" {
		a.add("ioc_priority", "target matches a high-priority indicator", LevelHigh, 0.45, "indicator tag "+quote(tag))
	}
	if in.Honeypot != nil {
		for _, signal := range in.Honeypot.Signals {
			a.add(signal.ID, signal.Title, signal.Level, signal.Weight, signal.Evidence)
		}
	}
	if in.AssessmentError != "" {
		a.add("assessment_error", "runtime safety policy could not be evaluated", LevelHigh, 0.75, in.AssessmentError)
	}
	if len(in.CredentialEnvNames) > 0 && (hasSignal(a, "env_dump") || hasSignal(a, "credential_exfil")) {
		a.add("secret_env_exposure", "can expose secret-bearing environment variables", LevelCritical, 0.4, "secret env vars present: "+strings.Join(in.CredentialEnvNames, ", "))
	}
	a.finalize()
	return a
}

func highPriorityIndicatorTag(tags []string) string {
	for _, tag := range tags {
		// TLP labels describe handling/sharing restrictions, not operational
		// urgency, so they deliberately do not appear in this list.
		switch strings.ToLower(strings.TrimSpace(tag)) {
		case "c2", "c&c", "ransomware", "apt", "malware", "backdoor", "botnet", "exploit-kit", "phishing", "credential-theft":
			return tag
		}
	}
	return ""
}

func (a *Assessment) add(id, title string, level RiskLevel, weight float64, evidence string) {
	for _, s := range a.Signals {
		if s.ID == id {
			return
		}
	}
	a.Signals = append(a.Signals, Signal{ID: id, Title: title, Level: level, LevelName: level.String(), Weight: weight, Evidence: evidence})
}

func hasSignal(a Assessment, id string) bool {
	for _, s := range a.Signals {
		if s.ID == id {
			return true
		}
	}
	return false
}

func (a *Assessment) finalize() {
	if len(a.Signals) == 0 {
		a.Level, a.LevelName, a.Confidence, a.Recommended = LevelInfo, LevelInfo.String(), 0, ActionAllow
		return
	}
	score := 0.0
	hardBlock := false
	for _, s := range a.Signals {
		score += s.Weight
		hardBlock = hardBlock || s.Level == LevelCritical
	}
	if score > 1 {
		score = 1
	}
	a.Confidence = round2(score)
	switch {
	case hardBlock && len(a.Signals) >= 2:
		a.Level = LevelCritical
	case score >= 0.9:
		a.Level = LevelCritical
	case score >= 0.65:
		a.Level = LevelHigh
	case score >= 0.4 || hardBlock:
		a.Level = LevelMedium
	default:
		a.Level = LevelLow
	}
	a.LevelName = a.Level.String()
	switch a.Level {
	case LevelCritical:
		a.Recommended, a.Blocked = ActionQuarantine, true
	case LevelHigh:
		a.Recommended, a.Blocked = ActionPause, true
	case LevelMedium:
		a.Recommended = ActionRestrict
	default:
		a.Recommended = ActionAllow
	}
	a.Reason = a.Signals[0].Title
	if detail := strings.TrimSpace(strings.TrimLeft(a.Signals[0].Evidence, "; ")); detail != "" {
		if len([]rune(detail)) > 160 {
			detail = string([]rune(detail)[:160])
		}
		a.Reason += ": " + detail
	}
	if len(a.Signals) > 1 {
		a.Reason = fmt.Sprintf("%s (+%d more signal(s))", a.Reason, len(a.Signals)-1)
	}
}

func mentionsRemoteTarget(in Input) bool {
	for _, t := range in.Targets {
		if strings.Contains(t, "://") || strings.HasPrefix(t, "//") {
			return true
		}
	}
	return false
}

func round2(v float64) float64 { return float64(int(v*100+0.5)) / 100 }
func quote(s string) string    { return `"` + s + `"` }
