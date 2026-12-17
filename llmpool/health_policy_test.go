package llmpool

import (
	"testing"
	"time"
)

func TestSetPolicyOverridesThresholdAndCooldown(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(2, 90*time.Second)
	if reg.Trip(1, "429", false) {
		t.Fatal("tripped on the first transient failure, want the second")
	}
	if !reg.Trip(1, "429", false) {
		t.Fatal("should trip on transient failure #2")
	}
	if d := time.Until(reg.Get(1).OpenUntil); d < 80*time.Second || d > 90*time.Second {
		t.Fatalf("cooldown = %v, want approximately 90s", d)
	}
	// A fixed override stays fixed instead of advancing through the ladder.
	reg.Trip(1, "401", true)
	if d := time.Until(reg.Get(1).OpenUntil); d < 80*time.Second || d > 90*time.Second {
		t.Fatalf("second cooldown = %v, want approximately 90s", d)
	}
}

func TestSetPolicyDisablesSoftTrip(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(-1, 0)
	for i := 0; i < 10; i++ {
		if reg.Trip(1, "429", false) {
			t.Fatalf("transient failure #%d tripped the breaker, want soft trips disabled", i+1)
		}
	}
	if reg.IsOpen(1) {
		t.Fatal("breaker should remain closed for transient failures")
	}
	if !reg.Trip(1, "401", true) {
		t.Fatal("hard failure must still trip immediately")
	}
	if d := time.Until(reg.Get(1).OpenUntil); d < 50*time.Second || d > 60*time.Second {
		t.Fatalf("cooldown = %v, want the default first ladder rung", d)
	}
}

func TestZeroPolicyKeepsDefaults(t *testing.T) {
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(0, 0)
	for i := 1; i < softTripAfter; i++ {
		if reg.Trip(1, "429", false) {
			t.Fatalf("tripped after %d transient failures, want %d", i, softTripAfter)
		}
	}
	if !reg.Trip(1, "429", false) {
		t.Fatalf("should trip on failure #%d", softTripAfter)
	}
	if d := time.Until(reg.Get(1).OpenUntil); d < 50*time.Second || d > 60*time.Second {
		t.Fatalf("cooldown = %v, want the first ladder rung", d)
	}
}
