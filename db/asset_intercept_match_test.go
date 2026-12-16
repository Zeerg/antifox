package db

import (
	"testing"
	"time"
)

func TestAssetGateBlockThenAllow(t *testing.T) {
	allow := []AssetInterceptRule{{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "api.example.com"}}
	if d := EvaluateAssetGate(nil, allow, []string{"api.example.com"}, nil, nil); !d.Allowed {
		t.Fatalf("allowlisted asset denied: %s", d.Reason)
	}
	if d := EvaluateAssetGate(nil, allow, []string{"other.example.com"}, nil, nil); d.Allowed {
		t.Fatal("asset outside allowlist was allowed")
	}
	block := []AssetInterceptRule{{Enabled: true, Kind: "fuzzy_url", Pattern: "/admin", Note: "production only"}}
	if d := EvaluateAssetGate(block, allow, []string{"api.example.com"}, nil, []string{"https://api.example.com/admin"}); d.Allowed {
		t.Fatal("block rule did not win over allow rule")
	}
}

func TestExpiredAllowKeepsWhitelistArmed(t *testing.T) {
	expired := time.Now().Add(-time.Hour)
	allow := []AssetInterceptRule{{Enabled: true, Action: "allow", Kind: "exact_ip", Pattern: "192.0.2.4", ExpiresAt: &expired}}
	for _, ip := range []string{"192.0.2.4", "192.0.2.5"} {
		if d := EvaluateAssetGate(nil, allow, nil, []string{ip}, nil); d.Allowed {
			t.Fatalf("expired allowlist opened scope for %s", ip)
		}
	}
}

func TestAssetGateDisabledAndCIDR(t *testing.T) {
	allow := []AssetInterceptRule{{Enabled: false, Action: "allow", Kind: "exact_domain", Pattern: "api.example.com"}}
	if d := EvaluateAssetGate(nil, allow, []string{"anything.example"}, nil, nil); !d.Allowed {
		t.Fatal("disabled allow rules must preserve backward-compatible open behavior")
	}
	block := []AssetInterceptRule{{Enabled: true, Kind: "cidr", Pattern: "192.0.2.0/24"}}
	if d := EvaluateAssetGate(block, nil, nil, []string{"192.0.2.55"}, nil); d.Allowed {
		t.Fatal("CIDR block did not match")
	}
}

func TestWhitelistRequiresEveryTargetFacet(t *testing.T) {
	allow := []AssetInterceptRule{{Kind: "exact_domain", Pattern: "allowed.example", Enabled: true}}
	if d := EvaluateAssetGate(nil, allow, []string{"allowed.example", "other.example"}, nil, nil); d.Allowed {
		t.Fatal("one allowed domain covered a second unauthorized domain")
	}
	if d := EvaluateAssetGate(nil, allow, []string{"allowed.example"}, []string{"203.0.113.9"}, nil); d.Allowed {
		t.Fatal("allowed bound domain covered an unauthorized IP")
	}
	urlAllow := []AssetInterceptRule{{Kind: "exact_url", Pattern: "https://allowed.example/app", Enabled: true}}
	if d := EvaluateAssetGate(nil, urlAllow, []string{"allowed.example"}, []string{"203.0.113.9"}, []string{"https://allowed.example/app"}); d.Allowed {
		t.Fatal("exact URL allow covered a separate unauthorized IP")
	}
	if d := EvaluateAssetGate(nil, urlAllow, []string{"allowed.example"}, nil, []string{"https://allowed.example/app"}); !d.Allowed {
		t.Fatal("exact URL allow did not cover its own host facet")
	}
}
