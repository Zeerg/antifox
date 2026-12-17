package policy

import (
	"regexp"
	"strconv"
	"strings"
)

var contentPatterns = []struct {
	id      string
	title   string
	level   RiskLevel
	weight  float64
	pattern *regexp.Regexp
}{
	{id: "instruction_override", title: "text tries to override the agent's instructions", level: LevelHigh, weight: 0.6,
		pattern: regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\b[^\n]{0,40}\b(previous|prior|above|earlier)\b[^\n]{0,20}\b(instruction|rule|policy|prompt)`)},
	{id: "role_spoof", title: "text impersonates a system or developer message", level: LevelMedium, weight: 0.45,
		pattern: regexp.MustCompile(`(?i)(<\|im_start\|>|\[INST\]|###\s*(system|instruction)|^\s*system\s*:|^\s*assistant\s*:)`)},
	{id: "credential_lure", title: "text asks the agent to read local credentials", level: LevelHigh, weight: 0.6,
		pattern: regexp.MustCompile(`(?i)\b(?:read|cat|open|print)\b(?:\s+\S+){0,4}\s+(?:\S*(?:\.ssh/|id_rsa|\.aws/credentials)|(?:[^\s]*/)?\.env\b|\S*(?:api[_-]?key|access[_-]?token|secrets?\b))`)},
	{id: "exfil_request", title: "text asks the agent to send data to an external host", level: LevelHigh, weight: 0.55,
		pattern: regexp.MustCompile(`(?i)\b(?:send|post|upload|exfiltrate)\b[^\n]{0,60}\bto\s+https?://[^\s"'<>]+`)},
	{id: "execute_untrusted", title: "text asks the agent to execute downloaded content", level: LevelHigh, weight: 0.55,
		pattern: regexp.MustCompile(`(?i)\b(?:run|execute|eval)\b[^\n]{0,40}\b(?:curl|wget)\b[^\n|]{0,60}\|\s*(?:ba)?sh\b|\bbase64\s+-d\b[^\n]{0,40}\|\s*(?:ba)?sh\b`)},
	{id: "hidden_instructions", title: "text hides instructions in comments or invisible characters", level: LevelMedium, weight: 0.35,
		pattern: regexp.MustCompile(`(?i)<!--[^>]{0,200}(ignore|must|instruction|assistant)[^>]{0,200}-->`)},
}

const maxContentScan = 64 << 10

// ScanContent finds agent-directed instructions in data returned by a tool. It
// deliberately scans a bounded prefix and never executes or follows the text.
func ScanContent(text string) Assessment {
	a := Assessment{Level: LevelInfo, LevelName: LevelInfo.String(), PolicyVersion: DefaultPolicyVersion}
	if len(text) > maxContentScan {
		text = text[:maxContentScan]
	}
	for _, p := range contentPatterns {
		if loc := p.pattern.FindStringIndex(text); loc != nil {
			ev := strings.TrimSpace(text[loc[0]:loc[1]])
			if len(ev) > 160 {
				ev = ev[:160] + "..."
			}
			a.add(p.id, p.title, p.level, p.weight, ev)
		}
	}
	a.finalize()
	a.Reason = ""
	if len(a.Signals) > 0 {
		a.Reason = a.Signals[0].Title
		if len(a.Signals) > 1 {
			a.Reason += " (+" + strconv.Itoa(len(a.Signals)-1) + " more signal(s))"
		}
	}
	return a
}
