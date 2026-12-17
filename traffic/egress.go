package traffic

import (
	"fmt"

	"antifox/security/policy"
)

const (
	EgressOff     = "off"
	EgressEnforce = "enforce"
)

type egressPolicy struct {
	mode    string
	allow   string
	matcher *policy.ScopeMatcher
}

// SetEgressPolicy hot-applies policy. An invalid allowlist is installed in a
// deny-all state and returned as an error; it is never silently relaxed.
func (t *Traffic) SetEgressPolicy(mode, allow string) error {
	if mode == "" {
		mode = EgressOff
	}
	matcher, err := policy.ParseScopeAllowlist(allow)
	if mode != EgressOff && mode != EgressEnforce {
		t.egress.Store(&egressPolicy{mode: EgressEnforce, allow: allow, matcher: matcher})
		return fmt.Errorf("invalid egress mode %q; installed fail-closed enforcement", mode)
	}
	t.egress.Store(&egressPolicy{mode: mode, allow: allow, matcher: matcher})
	// A host that previously fell back to raw tunneling must not keep bypassing
	// inspection after policy changes. Re-evaluate it on the next CONNECT.
	t.pass.Range(func(key, _ any) bool {
		t.pass.Delete(key)
		return true
	})
	return err
}

func (t *Traffic) EgressPolicy() (string, string) {
	p := t.egress.Load()
	if p == nil {
		return EgressOff, ""
	}
	return p.mode, p.allow
}

// OnEgressBlock installs the audit callback for pre-dial refusals.
func (t *Traffic) OnEgressBlock(fn func(host, method, rawURL string)) {
	if fn == nil {
		t.onEgressBlock.Store(nil)
		return
	}
	t.onEgressBlock.Store(&fn)
}

func egressBlockBody(host string) string {
	return fmt.Sprintf(`{"error":"egress blocked by AntiFox platform policy","host":%q,"message":"The destination is outside the authorized egress allowlist. No connection was established. This is platform policy, not a target WAF. Add the host to the runtime allowlist if authorized; do not attempt bypass."}`, host)
}
