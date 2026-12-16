package resetdata

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The data dir is also the agents' working directory, so agents leave files
// anywhere in it (i<intent>/ dirs, scripts, payloads). Rather than list what to
// delete, wipeDataDir keeps a fixed set of config entries and removes the rest.

// keptEntries are top-level data-dir entries that hold configuration.
var keptEntries = map[string]bool{
	"jwt.key":                      true, // session signing key; removing it logs everyone out
	"skills":                       true,
	".report_demo_template_seeded": true, // stops the demo report template being re-seeded
}

// partialEntries are top-level dirs whose config children are kept and whose
// other children are removed. A nil keep func empties the dir but keeps it,
// for dirs that something outside the data dir points at.
var partialEntries = map[string]func(name string) bool{
	"traffic":       func(name string) bool { return name == "_ca" }, // MITM CA, trusted by worker shells and the browser
	"report_assets": func(name string) bool { return strings.HasPrefix(name, "logo-") },
	"fs-sandbox":    nil, // root of the seeded filesystem MCP
}

// WipeDataDir removes engagement files from dataDir and keeps configuration.
// skillDir is kept too when it lies inside dataDir. preserveFiles names exact
// platform-owned files (such as an explicitly configured keyring) that must
// survive even when they live under an otherwise wiped directory. It keeps
// going after a failed removal and returns every error, so the caller can skip
// the DB wipe.
func WipeDataDir(dataDir, skillDir string, preserveFiles ...string) error {
	if err := checkOwnedDataDir(dataDir); err != nil {
		return err
	}
	if abs, err := filepath.Abs(dataDir); err == nil {
		dataDir = abs
	}
	keep := map[string]bool{}
	for k := range keptEntries {
		keep[k] = true
	}
	if top := topEntryWithin(dataDir, skillDir); top != "" {
		keep[top] = true
	}
	preserve := map[string]bool{}
	for _, file := range preserveFiles {
		abs, err := filepath.Abs(file)
		if err == nil {
			preserve[filepath.Clean(abs)] = true
		}
	}
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		name := e.Name()
		path := filepath.Join(dataDir, name)
		switch keepChild, partial := partialEntries[name]; {
		case keep[name]:
		case partial && e.IsDir():
			errs = append(errs, removeChildren(path, keepChild, preserve))
		case preserve[path]:
			// Exact platform-owned file outside a kept directory.
		case e.IsDir() && hasPreservedDescendant(path, preserve):
			errs = append(errs, removeChildren(path, nil, preserve))
		default:
			errs = append(errs, os.RemoveAll(path))
		}
	}
	return errors.Join(errs...)
}

func hasPreservedDescendant(dir string, preserve map[string]bool) bool {
	prefix := filepath.Clean(dir) + string(filepath.Separator)
	for path := range preserve {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func removeChildren(dir string, keep func(string) bool, preserve map[string]bool) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		if keep != nil && keep(e.Name()) {
			continue
		}
		if preserve[path] {
			continue
		}
		if e.IsDir() && hasPreservedDescendant(path, preserve) {
			errs = append(errs, removeChildren(path, nil, preserve))
			continue
		}
		errs = append(errs, os.RemoveAll(path))
	}
	return errors.Join(errs...)
}

// checkOwnedDataDir refuses to wipe a directory that doesn't look like an
// AntiFox data dir, because -data can point anywhere and everything not on the
// keep list is deleted. jwt.key is written there on first boot.
func checkOwnedDataDir(dataDir string) error {
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	if home, err := os.UserHomeDir(); err == nil && abs == filepath.Clean(home) {
		return fmt.Errorf("data dir %s is the home directory; refusing to wipe it", abs)
	}
	if abs == filepath.Dir(abs) {
		return fmt.Errorf("data dir %s is a filesystem root; refusing to wipe it", abs)
	}
	if _, err := os.Stat(filepath.Join(abs, "jwt.key")); err != nil {
		return fmt.Errorf("data dir %s has no jwt.key, so it may not be an AntiFox data dir; refusing to wipe it", abs)
	}
	for _, marker := range []string{".git", "go.mod"} {
		if _, err := os.Stat(filepath.Join(abs, marker)); err == nil {
			return fmt.Errorf("data dir %s contains %s, so it looks like a source tree; refusing to wipe it", abs, marker)
		}
	}
	return nil
}

// topEntryWithin returns the first path element of path relative to dir, or ""
// when path is not inside dir.
func topEntryWithin(dir, path string) string {
	rel, err := filepath.Rel(dir, path)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return ""
	}
	return strings.Split(rel, string(filepath.Separator))[0]
}
