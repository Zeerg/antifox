package audit

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

const maxAttrString = 512

var sensitiveKey = []string{
	"authorization", "cookie", "password", "passwd", "secret",
	"api_key", "apikey", "access_key", "private_key", "session_id", "credential",
	"dsn", "connection_string",
}

var valuePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)bearer\s+[a-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`(?i)\b(?:sk|ak)-[a-z0-9_-]{8,}`),
	regexp.MustCompile(`(?i)\bgh[pousr]_[a-z0-9]{8,}`),
	regexp.MustCompile(`(?i)postgres(?:ql)?://[^\s@]+:[^\s@]+@`),
	regexp.MustCompile(`(?i)\b(?:password|passwd|secret|token)\s*[=:]\s*[^\s,;]+`),
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
}

// Redact returns a recursively redacted copy of attrs. It never mutates the
// caller's maps or slices.
func Redact(attrs map[string]any) map[string]any {
	out := make(map[string]any, len(attrs))
	for k, v := range attrs {
		if isSensitiveKey(k) {
			out[k] = "[redacted]"
			continue
		}
		out[k] = redactValue(v)
	}
	return out
}

func isSensitiveKey(k string) bool {
	lower := strings.ToLower(k)
	// Match token as a complete suffix rather than a substring so metering
	// fields such as input_tokens and cache_read_tokens remain observable.
	if strings.HasSuffix(lower, "token") {
		return true
	}
	for _, needle := range sensitiveKey {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func redactValue(v any) any {
	switch val := v.(type) {
	case string:
		return redactString(val)
	case []string:
		out := make([]string, len(val))
		for i, s := range val {
			out[i] = redactString(s)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = redactValue(item)
		}
		return out
	case map[string]any:
		return Redact(val)
	case map[string]string:
		out := make(map[string]any, len(val))
		for k, item := range val {
			if isSensitiveKey(k) {
				out[k] = "[redacted]"
			} else {
				out[k] = redactString(item)
			}
		}
		return out
	default:
		return v
	}
}

func redactString(s string) string {
	for _, re := range valuePatterns {
		s = re.ReplaceAllStringFunc(s, func(match string) string {
			if i := strings.Index(match, " "); i > 0 {
				return match[:i+1] + "[redacted]"
			}
			return "[redacted]"
		})
	}
	s = strings.ToValidUTF8(s, "?")
	if len(s) > maxAttrString {
		s = s[:maxAttrString]
		for !utf8.ValidString(s) && len(s) > 0 {
			s = s[:len(s)-1]
		}
		s += "[truncated]"
	}
	return s
}
