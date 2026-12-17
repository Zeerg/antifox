package report

import (
	"strings"
	"testing"
)

func TestVerifiedEvidenceAugmentsExistingReproduction(t *testing.T) {
	f := FindingInput{
		VulnClass:              "authorization",
		Summary:                "object access",
		Reproduction:           []byte(`{"entry_point":"GET /api/objects/7","steps":[{"request":"GET /api/objects/7 HTTP/1.1","response":"HTTP/1.1 200 OK","expected":"object returned","proves":"cross-tenant access"}]}`),
		EvidenceSourceMaterial: "=== Evidence version 1 | role: proof | exchange: original ===\nRequest SHA256: abc\n[request]\nGET /api/objects/7 HTTP/1.1",
	}
	detail := assembleVuln("en-US", f, Enrichment{}, "1", t.TempDir(), nil)
	var joined strings.Builder
	for _, block := range detail.TestProcess {
		joined.WriteString(block.Content)
		joined.WriteByte('\n')
	}
	text := joined.String()
	if !strings.Contains(text, "cross-tenant access") || !strings.Contains(text, "Evidence version 1") {
		t.Fatalf("snapshot replaced or omitted existing reproduction:\n%s", text)
	}
	if strings.Index(text, "cross-tenant access") > strings.Index(text, "Evidence version 1") {
		t.Fatalf("verified snapshots must augment the reproduction, not precede it:\n%s", text)
	}
}
