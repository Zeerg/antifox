package policy

import (
	"fmt"
	"net"
	"strings"
)

// ScopeMatcher matches exact hosts, .suffixes, exact IPs, CIDRs, or "*".
// Invalid entries are retained as errors; enforcement callers must reject them
// or fail closed rather than silently dropping a malformed authorization rule.
type ScopeMatcher struct {
	allowAll bool
	exact    map[string]bool
	suffixes []string
	nets     []*net.IPNet
	invalid  []string
}

func ParseScopeAllowlist(list string) (*ScopeMatcher, error) {
	m := &ScopeMatcher{exact: map[string]bool{}}
	for _, item := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == '\n' || r == ';' }) {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		switch {
		case item == "*":
			m.allowAll = true
		case strings.Contains(item, "/"):
			if _, n, err := net.ParseCIDR(item); err != nil {
				m.invalid = append(m.invalid, item)
			} else {
				m.nets = append(m.nets, n)
			}
		case strings.HasPrefix(item, "."):
			suffix := strings.TrimSuffix(strings.ToLower(item), ".")
			if len(suffix) < 2 || strings.ContainsAny(suffix, " /:@[]") {
				m.invalid = append(m.invalid, item)
			} else {
				m.suffixes = append(m.suffixes, suffix)
			}
		default:
			host := normalizeScopeHost(item)
			if host == "" || strings.ContainsAny(host, " /@") || (net.ParseIP(host) == nil && (strings.Contains(host, ":") || !validScopeHostname(host))) {
				m.invalid = append(m.invalid, item)
			} else {
				m.exact[host] = true
			}
		}
	}
	if len(m.invalid) > 0 {
		return m, fmt.Errorf("invalid egress allowlist entries: %s", strings.Join(m.invalid, ", "))
	}
	return m, nil
}

func validScopeHostname(host string) bool {
	if strings.HasPrefix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
				return false
			}
		}
	}
	return true
}

func normalizeScopeHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if hostOnly, _, err := net.SplitHostPort(h); err == nil {
		h = hostOnly
	}
	h = strings.Trim(h, "[]")
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return strings.TrimSuffix(h, ".")
}

func (m *ScopeMatcher) AllowsAll() bool {
	return m != nil && len(m.invalid) == 0 && m.allowAll
}

// Allowed reports whether host is authorized. Empty host and nil matcher deny.
func (m *ScopeMatcher) Allowed(host string) bool {
	if m == nil || len(m.invalid) > 0 {
		return false
	}
	if m.allowAll {
		return true
	}
	h := normalizeScopeHost(host)
	if h == "" {
		return false
	}
	if m.exact[h] {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		for _, n := range m.nets {
			if n.Contains(ip) {
				return true
			}
		}
	}
	for _, suffix := range m.suffixes {
		if h == strings.TrimPrefix(suffix, ".") || strings.HasSuffix(h, suffix) {
			return true
		}
	}
	return false
}
