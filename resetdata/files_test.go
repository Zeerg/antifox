package resetdata

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFiles(t *testing.T, root string, paths ...string) {
	t.Helper()
	for _, p := range paths {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestWipeDataDirKeepsConfigAndRemovesEngagementFiles(t *testing.T) {
	dir := t.TempDir()
	kept := []string{
		"jwt.key",
		".report_demo_template_seeded",
		"skills/xss-testing/SKILL.md",
		"custom-skills/mine/SKILL.md",
		"traffic/_ca/mitmproxy-ca.pem",
		"report_assets/logo-abc.png",
	}
	removed := []string{
		"traffic/_index/index.sqlite",
		"traffic/_blobs/sha256/aa/bb",
		"traffic/example.com/GET/1/request.http",
		"transcripts/exp1-main.jsonl",
		"transcripts/conv-3/subagents/agent-1.jsonl",
		"memory/MEMORY.md",
		"sessions/conv-3/notes.txt",
		"cmd-output/big.txt",
		".tools/t.py",
		"reports/task-1-20261208.docx",
		"report_assets/evidence/42/shot.png",
		"fs-sandbox/loot.txt",
		"i17/exploit.py",
		"payload.txt",
	}
	writeFiles(t, dir, kept...)
	writeFiles(t, dir, removed...)

	if err := WipeDataDir(dir, filepath.Join(dir, "custom-skills")); err != nil {
		t.Fatalf("WipeDataDir: %v", err)
	}
	for _, p := range kept {
		if !exists(filepath.Join(dir, p)) {
			t.Errorf("config entry %s was removed", p)
		}
	}
	for _, p := range removed {
		if exists(filepath.Join(dir, p)) {
			t.Errorf("engagement file %s was kept", p)
		}
	}
	for _, d := range []string{"traffic", "report_assets", "fs-sandbox"} {
		if !exists(filepath.Join(dir, d)) {
			t.Errorf("dir %s should be emptied, not removed", d)
		}
	}
}

func TestWipeDataDirRefusesForeignDirectories(t *testing.T) {
	cases := map[string][]string{
		"no jwt.key":  {"notes.txt"},
		"source tree": {"jwt.key", "go.mod"},
		"git repo":    {"jwt.key", ".git/HEAD"},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeFiles(t, dir, files...)
			if err := WipeDataDir(dir, filepath.Join(dir, "skills")); err == nil || !strings.Contains(err.Error(), "refusing") {
				t.Fatalf("want refusal, got %v", err)
			}
			for _, f := range files {
				if !exists(filepath.Join(dir, f)) {
					t.Errorf("%s was removed despite the refusal", f)
				}
			}
		})
	}
}

// With -data set to the install directory, jwt.key is present because the
// server wrote it there, so only the executable gives the directory away.
func TestWipeDataDirRefusesInstallDirectory(t *testing.T) {
	cases := map[string]string{ // executable path inside the data dir
		"executable at the top":        "antifox",
		"executable in a subdirectory": "bin/antifox",
	}
	for name, exe := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			files := []string{"jwt.key", exe, "config.json", "start.sh", "venv/bin/python3", "skills/xss-testing/SKILL.md"}
			writeFiles(t, dir, files...)
			err := wipeDataDir(dir, filepath.Join(dir, "skills"), filepath.Join(dir, exe))
			if err == nil || !strings.Contains(err.Error(), "refusing") {
				t.Fatalf("want refusal, got %v", err)
			}
			for _, f := range files {
				if !exists(filepath.Join(dir, f)) {
					t.Errorf("%s was removed despite the refusal", f)
				}
			}
		})
	}
}

func TestWipeDataDirRefusesInstallDirectoryReachedThroughSymlink(t *testing.T) {
	install := t.TempDir()
	files := []string{"jwt.key", "antifox", "config.json"}
	writeFiles(t, install, files...)
	link := filepath.Join(t.TempDir(), "data")
	if err := os.Symlink(install, link); err != nil {
		t.Skipf("cannot create a symlink (%v) — skipping", err)
	}
	err := wipeDataDir(link, filepath.Join(link, "skills"), filepath.Join(install, "antifox"))
	if err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("want refusal, got %v", err)
	}
	for _, f := range files {
		if !exists(filepath.Join(install, f)) {
			t.Errorf("%s was removed despite the refusal", f)
		}
	}
}

// The default layout puts data/ beside the executable, which must still be wiped.
func TestWipeDataDirAllowsDataDirBesideExecutable(t *testing.T) {
	install := t.TempDir()
	writeFiles(t, install, "antifox", "config.json", "data/jwt.key", "data/payload.txt")
	data := filepath.Join(install, "data")
	if err := wipeDataDir(data, filepath.Join(data, "skills"), filepath.Join(install, "antifox")); err != nil {
		t.Fatalf("wipeDataDir: %v", err)
	}
	if exists(filepath.Join(data, "payload.txt")) {
		t.Error("engagement file data/payload.txt was kept")
	}
	for _, f := range []string{"antifox", "config.json", "data/jwt.key"} {
		if !exists(filepath.Join(install, f)) {
			t.Errorf("%s was removed", f)
		}
	}
}
