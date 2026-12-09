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
// skillDir is kept too when it lies inside dataDir. It keeps going after a
// failed removal and returns every error, so the caller can skip the DB wipe.
func WipeDataDir(dataDir, skillDir string) error {
	exe, _ := os.Executable() // "" on error skips the install-directory check
	return wipeDataDir(dataDir, skillDir, exe)
}

// wipeDataDir is WipeDataDir with the running executable's path passed in.
func wipeDataDir(dataDir, skillDir, exe string) error {
	if err := checkOwnedDataDir(dataDir, exe); err != nil {
		return err
	}
	keep := map[string]bool{}
	for k := range keptEntries {
		keep[k] = true
	}
	if top := topEntryWithin(dataDir, skillDir); top != "" {
		keep[top] = true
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
			errs = append(errs, removeChildren(path, keepChild))
		default:
			errs = append(errs, os.RemoveAll(path))
		}
	}
	return errors.Join(errs...)
}

func removeChildren(dir string, keep func(string) bool) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		if keep != nil && keep(e.Name()) {
			continue
		}
		errs = append(errs, os.RemoveAll(filepath.Join(dir, e.Name())))
	}
	return errors.Join(errs...)
}

// checkOwnedDataDir refuses to wipe a directory that doesn't look like an
// AntiFox data dir, because -data can point anywhere and everything not on the
// keep list is deleted. jwt.key is written there on first boot. That includes
// an install directory named by -data, so a directory that holds the running
// executable (exe) is refused as well: the wipe would delete the binary and
// everything installed beside it.
func checkOwnedDataDir(dataDir, exe string) error {
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	if exe != "" && topEntryWithin(realPath(abs), realPath(exe)) != "" {
		return fmt.Errorf("data dir %s contains the running executable %s, so it looks like the install directory; refusing to wipe it", abs, exe)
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

// realPath resolves symlinks so that two spellings of one location compare
// equal. A path that cannot be resolved is returned as given.
func realPath(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return path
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
