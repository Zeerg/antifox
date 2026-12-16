package db

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The Docker image bakes docker/npm-tools as npm's global tree so the seeded
// `npx <package>@<version>` commands run without a download. A seed whose
// version is not in that lockfile makes npx fetch a different copy at runtime,
// one whose browser build the image does not ship.
func TestMCPSeedPinsMatchImageTools(t *testing.T) {
	raw, err := os.ReadFile("../docker/npm-tools/package.json")
	if err != nil {
		t.Fatal(err)
	}
	var pkg struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if err := json.Unmarshal(raw, &pkg); err != nil {
		t.Fatal(err)
	}
	for _, spec := range []string{browserMCPPackage, filesystemMCPPackage} {
		at := strings.LastIndex(spec, "@")
		if at <= 0 {
			t.Fatalf("seed %q is not pinned to an exact version", spec)
		}
		name, version := spec[:at], spec[at+1:]
		if got := pkg.Dependencies[name]; got != version {
			t.Errorf("db seed pins %s@%s but docker/npm-tools/package.json has %q", name, version, got)
		}
	}
}
