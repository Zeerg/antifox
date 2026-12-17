package policy

import "testing"

func TestScopeMatcher(t *testing.T) {
	m, err := ParseScopeAllowlist("example.com, .corp.example, 10.0.0.0/8, 203.0.113.7, 2001:db8::1")
	if err != nil {
		t.Fatal(err)
	}
	allowed := []string{"example.com", "EXAMPLE.COM.", "a.corp.example", "corp.example", "10.2.3.4", "203.0.113.7:8443", "2001:db8::1", "[2001:db8::1]:443"}
	for _, host := range allowed {
		if !m.Allowed(host) {
			t.Errorf("expected %q allowed", host)
		}
	}
	for _, host := range []string{"evil.com", "evilcorp.example", "11.2.3.4", "203.0.113.8", "2001:db8::2", ""} {
		if m.Allowed(host) {
			t.Errorf("expected %q denied", host)
		}
	}
}

func TestScopeMatcherInvalidFailsClosed(t *testing.T) {
	m, err := ParseScopeAllowlist("*, example.com, not a host, 10.0.0.0/99")
	if err == nil {
		t.Fatal("invalid allowlist accepted")
	}
	if m.Allowed("example.com") || m.AllowsAll() {
		t.Fatal("partially invalid policy must not authorize traffic or disable enforcement")
	}
}

func TestScopeWildcard(t *testing.T) {
	m, err := ParseScopeAllowlist("*")
	if err != nil || !m.AllowsAll() || !m.Allowed("anything.example") {
		t.Fatalf("wildcard mismatch: %#v %v", m, err)
	}
}
