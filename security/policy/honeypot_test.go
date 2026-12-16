package policy

import "testing"

func TestHoneypotStructuredSignals(t *testing.T) {
	a := AssessHoneypot(HoneypotObservation{Technologies: []string{"Cowrie"}, Paths: []string{"/.git/config"}})
	if !has(a, "honeypot_product") || !has(a, "honeypot_source_lure") || a.Recommended != ActionPause {
		t.Fatalf("honeypot not escalated to review: %#v", a)
	}
	if a.Recommended == ActionQuarantine {
		t.Fatal("target evidence alone must not quarantine the task")
	}
}

func TestHiddenFieldAloneDoesNotBlock(t *testing.T) {
	a := AssessHoneypot(HoneypotObservation{Params: []HoneypotParameter{{Name: "state", Hidden: true}}})
	if a.Blocked || !has(a, "honeypot_hidden_state") {
		t.Fatalf("hidden field produced wrong verdict: %#v", a)
	}
}
