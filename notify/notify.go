// Package notify implements outbound finding-notification adapters. It is a
// standard-library-only leaf package: database and HTTP API orchestration live
// elsewhere, while signing, rendering, filtering, and transport safety remain
// independently testable here.
package notify

const (
	KindDingTalk = "dingtalk"
	KindFeishu   = "feishu"
	KindWeCom    = "wecom"
	KindWebhook  = "webhook"
	KindTelegram = "telegram"
	KindEmail    = "email"
)

const (
	EventFindingCreated       = "finding_created"
	EventFindingStatusChanged = "finding_status_changed"
)

const InitKind = KindDingTalk

var severityRank = map[string]int{
	"low": 1, "medium": 2, "high": 3, "critical": 4,
}

func SeverityRank(severity string) int { return severityRank[severity] }

// Lang optionally supplies a language for display labels. English is the safe
// default; unknown values also resolve to English.
var Lang func() string

func labelLang() string {
	if Lang != nil && Lang() == "en" {
		return "en"
	}
	return "en"
}

var severityLabels = map[string]map[string]string{
	"en": {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"},
}

var statusLabels = map[string]map[string]string{
	"en": {
		"open": "Open", "pending": "Pending", "in_progress": "In progress",
		"confirmed": "Confirmed", "resolved": "Resolved", "fixed": "Fixed",
		"false_positive": "False positive", "ignored": "Ignored", "duplicate": "Duplicate",
		"risk_accepted": "Risk accepted",
	},
}

func SeverityLabel(severity string) string {
	if v, ok := severityLabels[labelLang()][severity]; ok {
		return v
	}
	return severity
}

func StatusLabel(status string) string {
	if v, ok := statusLabels[labelLang()][status]; ok {
		return v
	}
	return status
}

func AtLeast(severity, min string) bool {
	if min == "" {
		return true
	}
	return SeverityRank(severity) >= SeverityRank(min)
}
