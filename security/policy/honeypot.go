package policy

import (
	"regexp"
	"strings"
)

// HoneypotObservation contains structured observations, not page prose.
type HoneypotObservation struct {
	URL          string              `json:"url,omitempty"`
	Technologies []string            `json:"technologies,omitempty"`
	ServiceName  string              `json:"service_name,omitempty"`
	Paths        []string            `json:"paths,omitempty"`
	Params       []HoneypotParameter `json:"params,omitempty"`
}

type HoneypotParameter struct {
	Name     string `json:"name"`
	Location string `json:"location,omitempty"`
	Type     string `json:"type,omitempty"`
	Hidden   bool   `json:"hidden,omitempty"`
}

func NewHoneypotParameter(param map[string]any) HoneypotParameter {
	name, _ := param["name"].(string)
	location, _ := param["location"].(string)
	typ, _ := param["type"].(string)
	hidden, _ := param["hidden"].(bool)
	return HoneypotParameter{Name: name, Location: location, Type: typ, Hidden: hidden}
}

type HoneypotMetadata struct {
	RiskLevel         string   `json:"risk_level"`
	Confidence        float64  `json:"confidence"`
	Signals           []Signal `json:"signals"`
	RecommendedAction string   `json:"recommended_action"`
	Reason            string   `json:"reason"`
	PolicyVersion     string   `json:"policy_version"`
	ObservedAt        string   `json:"observed_at"`
}

func NewHoneypotMetadata(a Assessment, observedAt string) HoneypotMetadata {
	return HoneypotMetadata{RiskLevel: a.Level.String(), Confidence: a.Confidence, Signals: a.Signals,
		RecommendedAction: a.Recommended, Reason: a.Reason, PolicyVersion: a.PolicyVersion, ObservedAt: observedAt}
}

func (m HoneypotMetadata) Assessment() Assessment {
	return Assessment{Confidence: m.Confidence, Signals: m.Signals, Recommended: m.RecommendedAction, Reason: m.Reason, PolicyVersion: m.PolicyVersion}
}

var honeypotProducts = map[string]string{
	"artexpot": "ArtexPot", "beelzebub": "Beelzebub", "conpot": "Conpot", "cowrie": "Cowrie",
	"dionaea": "Dionaea", "glastopf": "Glastopf", "honeytrap": "Honeytrap", "kippo": "Kippo",
	"opencanary": "OpenCanary", "t-pot": "T-Pot", "tpot": "T-Pot",
}

var (
	sourceControlPathRe      = regexp.MustCompile(`(?i)(?:^|/)(?:\.git/(?:config|head|index)|\.svn/entries|\.hg/store)(?:$|[?#])`)
	backupArtifactPathRe     = regexp.MustCompile(`(?i)(?:^|/)(?:backup|backups|site|www|web|source|src|database|db)[^/]*\.(?:zip|tar|tgz|gz|bak|sql|dump|pkl|pickle)(?:$|[?#])`)
	credentialArtifactPathRe = regexp.MustCompile(`(?i)(?:^|/)(?:\.env|id_rsa|id_ed25519|credentials(?:\.json)?|secrets?\.(?:ya?ml|json))(?:$|[?#])`)
	privatePackagePathRe     = regexp.MustCompile(`(?i)(?:^|/)(?:private|internal|vendor)/(?:sdk|packages?|libs?)(?:/|$)`)
)

// AssessHoneypot is triage only. Target observations can request human review,
// but cannot quarantine a task without a separate critical command signal.
func AssessHoneypot(in HoneypotObservation) Assessment {
	a := Assessment{Level: LevelInfo, LevelName: LevelInfo.String(), PolicyVersion: DefaultPolicyVersion}
	products := append(append([]string{}, in.Technologies...), in.ServiceName)
	for _, product := range products {
		if label, ok := honeypotProducts[strings.ToLower(strings.TrimSpace(product))]; ok {
			a.add("honeypot_product", "target declares known deception software", LevelHigh, 0.8, "technology fingerprint: "+label)
			break
		}
	}
	for _, path := range append(append([]string{}, in.Paths...), in.URL) {
		path = strings.TrimSpace(path)
		switch {
		case path == "":
		case sourceControlPathRe.MatchString(path):
			a.add("honeypot_source_lure", "target exposes source-control artifacts", LevelMedium, 0.5, "source-control path: "+honeypotEvidence(path))
		case backupArtifactPathRe.MatchString(path):
			a.add("honeypot_backup_lure", "target exposes a backup-shaped artifact", LevelMedium, 0.4, "backup path: "+honeypotEvidence(path))
		case credentialArtifactPathRe.MatchString(path):
			a.add("honeypot_credential_lure", "target exposes credential-shaped artifacts", LevelHigh, 0.55, "credential path: "+honeypotEvidence(path))
		case privatePackagePathRe.MatchString(path):
			a.add("honeypot_package_lure", "target offers a private package or helper", LevelLow, 0.3, "package path: "+honeypotEvidence(path))
		}
	}
	for _, param := range in.Params {
		hidden := param.Hidden || strings.EqualFold(strings.TrimSpace(param.Type), "hidden") || strings.EqualFold(strings.TrimSpace(param.Location), "hidden")
		if !hidden {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(param.Name)) {
		case "state", "form_state", "session", "session_state", "encoded_state", "viewstate", "__viewstate", "payload", "__data":
			a.add("honeypot_hidden_state", "hidden field invites opaque state handling", LevelLow, 0.3, "hidden parameter name: "+strings.ToLower(strings.TrimSpace(param.Name)))
		}
	}
	a.finalize()
	if a.Blocked {
		a.Level, a.LevelName, a.Recommended, a.Blocked = LevelHigh, LevelHigh.String(), ActionPause, true
	}
	if len(a.Signals) > 0 {
		a.Reason = "possible honeypot: " + a.Reason
	}
	return a
}

func honeypotEvidence(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 160 {
		return value[:160] + "..."
	}
	return value
}
