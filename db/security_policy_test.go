package db

import "testing"

func TestRuntimePolicyDefaultsRemainCompatible(t *testing.T) {
	p := DefaultRuntimePolicy()
	if p.ReadOnlyMode || p.EgressMode != "off" {
		t.Fatalf("unexpected aggressive defaults: %#v", p)
	}
	if !p.RiskEngineEnabled || !p.FailClosed {
		t.Fatalf("explainable risk/fail-closed defaults missing: %#v", p)
	}
	if err := ValidateRuntimePolicy(p); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimePolicyRejectsMalformedScope(t *testing.T) {
	p := DefaultRuntimePolicy()
	p.EgressMode = "enforce"
	p.EgressAllow = "example.com, bad host"
	if err := ValidateRuntimePolicy(p); err == nil {
		t.Fatal("malformed scope policy accepted")
	}
}

func TestLoadRuntimePolicyRejectsPersistedFailOpen(t *testing.T) {
	d := scratchDB(t)
	if err := d.SetBool(settingFailClosed, false); err != nil {
		t.Fatal(err)
	}
	if _, err := d.LoadRuntimePolicy(); err == nil {
		t.Fatal("persisted fail_closed=false was accepted")
	}
	if err := ValidateRuntimePolicy(RuntimePolicy{EgressMode: "off", FailClosed: false}); err == nil {
		t.Fatal("ValidateRuntimePolicy accepted fail_closed=false")
	}
}
