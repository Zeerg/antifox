package delivery_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"antifox/engagement/delivery"
)

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func shaHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func dirEntries(t *testing.T, dir string) []os.DirEntry {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	return entries
}

func mustCreate(t *testing.T, ws, src, dest string) delivery.Snapshot {
	t.Helper()
	snap, err := delivery.Create(ws, src, dest)
	if err != nil {
		t.Fatalf("Create(%q, %q): %v", ws, src, err)
	}
	return snap
}

func storedPath(dest string, snap delivery.Snapshot) string {
	return filepath.Join(dest, filepath.FromSlash(snap.StoredPath))
}

func TestCreateValidAndVerify(t *testing.T) {
	ws := t.TempDir()
	dest := filepath.Join(t.TempDir(), "nested", "snapshots")
	data := []byte("quarterly report contents\n")
	writeFile(t, filepath.Join(ws, "docs", "report.txt"), data)

	snap, err := delivery.Create(ws, "docs/report.txt", dest)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if snap.SourcePath != "docs/report.txt" {
		t.Fatalf("SourcePath = %q, want docs/report.txt", snap.SourcePath)
	}
	if snap.StoredPath == "" || filepath.IsAbs(snap.StoredPath) || strings.Contains(snap.StoredPath, "/") {
		t.Fatalf("StoredPath = %q, want a relative base name", snap.StoredPath)
	}
	if snap.Size != int64(len(data)) {
		t.Fatalf("Size = %d, want %d", snap.Size, len(data))
	}
	if snap.SHA256 != shaHex(data) {
		t.Fatalf("SHA256 = %q, want %q", snap.SHA256, shaHex(data))
	}
	if snap.StoredPath == snap.SourcePath {
		t.Fatalf("stored path must not equal source path")
	}

	stored := storedPath(dest, snap)
	got, err := os.ReadFile(stored)
	if err != nil {
		t.Fatalf("read stored: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("stored contents = %q, want %q", got, data)
	}
	info, err := os.Lstat(stored)
	if err != nil {
		t.Fatalf("lstat stored: %v", err)
	}
	if info.Mode().Perm() != 0o444 {
		t.Fatalf("stored mode = %v, want 0444", info.Mode().Perm())
	}
	if err := delivery.Verify(snap, dest); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	size, digest, err := delivery.HashFile(stored)
	if err != nil {
		t.Fatalf("HashFile: %v", err)
	}
	if size != snap.Size || digest != snap.SHA256 {
		t.Fatalf("HashFile = (%d, %s), want (%d, %s)", size, digest, snap.Size, snap.SHA256)
	}
}

func TestSnapshotJSONTags(t *testing.T) {
	snap := delivery.Snapshot{
		SourcePath: "a.txt",
		StoredPath: "snap-abc.bin",
		Size:       12,
		SHA256:     strings.Repeat("a", 64),
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, key := range []string{"source_path", "stored_path", "size", "sha256"} {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("missing JSON tag %q in %s", key, raw)
		}
	}
}

func TestIdenticalContentUnderDifferentPaths(t *testing.T) {
	ws := t.TempDir()
	dest := t.TempDir()
	data := []byte("same bytes in two locations")
	writeFile(t, filepath.Join(ws, "a", "one.txt"), data)
	writeFile(t, filepath.Join(ws, "b", "two.txt"), data)

	first := mustCreate(t, ws, "a/one.txt", dest)
	second := mustCreate(t, ws, "b/two.txt", dest)

	if first.Size != second.Size || first.SHA256 != second.SHA256 {
		t.Fatalf("snapshots differ for identical content: %+v vs %+v", first, second)
	}
	if first.SourcePath != "a/one.txt" || second.SourcePath != "b/two.txt" {
		t.Fatalf("source paths = %q, %q", first.SourcePath, second.SourcePath)
	}
	if first.StoredPath == second.StoredPath {
		t.Fatalf("stored paths must be unique, both = %q", first.StoredPath)
	}
	for _, snap := range []delivery.Snapshot{first, second} {
		if err := delivery.Verify(snap, dest); err != nil {
			t.Fatalf("Verify(%+v): %v", snap, err)
		}
		got, err := os.ReadFile(storedPath(dest, snap))
		if err != nil {
			t.Fatalf("read stored: %v", err)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("stored content = %q", got)
		}
	}
	if entries := dirEntries(t, dest); len(entries) != 2 {
		t.Fatalf("destination has %d entries, want 2", len(entries))
	}
}

func TestSourceMutationAfterSnapshot(t *testing.T) {
	ws := t.TempDir()
	dest := t.TempDir()
	original := []byte("original immutable bytes")
	writeFile(t, filepath.Join(ws, "file.txt"), original)

	snap := mustCreate(t, ws, "file.txt", dest)
	stored := storedPath(dest, snap)

	if err := os.WriteFile(filepath.Join(ws, "file.txt"), []byte("MUTATED source bytes!"), 0o644); err != nil {
		t.Fatalf("mutate source: %v", err)
	}
	if err := delivery.Verify(snap, dest); err != nil {
		t.Fatalf("Verify after source mutation: %v", err)
	}
	got, err := os.ReadFile(stored)
	if err != nil {
		t.Fatalf("read stored: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("snapshot changed after source mutation: %q", got)
	}
	size, digest, err := delivery.HashFile(stored)
	if err != nil {
		t.Fatalf("HashFile: %v", err)
	}
	if size != snap.Size || digest != snap.SHA256 {
		t.Fatalf("stored hash changed: (%d, %s)", size, digest)
	}

	if err := os.WriteFile(filepath.Join(ws, "file.txt"), []byte("short"), 0o644); err != nil {
		t.Fatalf("shrink source: %v", err)
	}
	if err := delivery.Verify(snap, dest); err != nil {
		t.Fatalf("Verify after source shrink: %v", err)
	}

	if err := os.Remove(filepath.Join(ws, "file.txt")); err != nil {
		t.Fatalf("remove source: %v", err)
	}
	if err := delivery.Verify(snap, dest); err != nil {
		t.Fatalf("Verify after source removal: %v", err)
	}
}

func TestAbsoluteSourceInsideWorkspace(t *testing.T) {
	ws := t.TempDir()
	dest := t.TempDir()
	writeFile(t, filepath.Join(ws, "sub", "abs.txt"), []byte("absolute source"))

	snap, err := delivery.Create(ws, filepath.Join(ws, "sub", "abs.txt"), dest)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if snap.SourcePath != "sub/abs.txt" {
		t.Fatalf("SourcePath = %q, want sub/abs.txt", snap.SourcePath)
	}
	if err := delivery.Verify(snap, dest); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestSymlinkedWorkspaceRootAlias(t *testing.T) {
	base := t.TempDir()
	realRoot := filepath.Join(base, "real")
	linkRoot := filepath.Join(base, "link")
	if err := os.MkdirAll(realRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(realRoot, "x.txt"), []byte("via root alias"))
	if err := os.Symlink(realRoot, linkRoot); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	dest := t.TempDir()

	snap := mustCreate(t, linkRoot, "x.txt", dest)
	if snap.SourcePath != "x.txt" {
		t.Fatalf("SourcePath = %q", snap.SourcePath)
	}
	if err := delivery.Verify(snap, dest); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// Absolute source via either the alias or canonical root resolves in-workspace.
	snap2 := mustCreate(t, linkRoot, filepath.Join(linkRoot, "x.txt"), dest)
	if snap2.SourcePath != "x.txt" {
		t.Fatalf("SourcePath = %q", snap2.SourcePath)
	}
	canonicalRoot, err := filepath.EvalSymlinks(realRoot)
	if err != nil {
		t.Fatal(err)
	}
	snap3 := mustCreate(t, linkRoot, filepath.Join(canonicalRoot, "x.txt"), dest)
	if snap3.SourcePath != "x.txt" {
		t.Fatalf("SourcePath = %q", snap3.SourcePath)
	}
}

func TestRejectsTraversal(t *testing.T) {
	parent := t.TempDir()
	ws := filepath.Join(parent, "ws")
	dest := filepath.Join(parent, "dest")
	if err := os.MkdirAll(filepath.Join(ws, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(parent, "outside.txt"), []byte("outside"))
	writeFile(t, filepath.Join(ws, "inside.txt"), []byte("inside"))

	bad := []string{
		"../outside.txt",
		"sub/../../outside.txt",
		"sub/../inside.txt",
		"./../outside.txt",
		ws + "/sub/../inside.txt",
		"..",
	}
	for _, src := range bad {
		if _, err := delivery.Create(ws, src, dest); err == nil {
			t.Errorf("Create accepted traversal source %q", src)
		} else if !errors.Is(err, delivery.ErrTraversal) {
			t.Errorf("Create(%q) error = %v, want ErrTraversal", src, err)
		}
	}
	if entries := dirEntries(t, dest); len(entries) != 0 {
		t.Fatalf("destination was modified on rejected sources: %v", entries)
	}
}

func TestRejectsAbsoluteSourceOutsideWorkspace(t *testing.T) {
	ws := t.TempDir()
	other := t.TempDir()
	dest := t.TempDir()
	writeFile(t, filepath.Join(ws, "ok.txt"), []byte("ok"))
	outsideFile := filepath.Join(other, "secret.txt")
	writeFile(t, outsideFile, []byte("secret"))

	for _, src := range []string{
		outsideFile,
		filepath.Join(ws+"-sibling", "x.txt"),
		"/etc/hosts",
	} {
		if _, err := delivery.Create(ws, src, dest); err == nil {
			t.Errorf("Create accepted outside source %q", src)
		} else if !errors.Is(err, delivery.ErrOutsideWorkspace) {
			t.Errorf("Create(%q) error = %v, want ErrOutsideWorkspace", src, err)
		}
	}
	if entries := dirEntries(t, dest); len(entries) != 0 {
		t.Fatalf("destination was modified on rejected sources: %v", entries)
	}
}

func TestRejectsSymlinkFile(t *testing.T) {
	ws := t.TempDir()
	dest := t.TempDir()
	writeFile(t, filepath.Join(ws, "real.txt"), []byte("real"))
	outside := filepath.Join(t.TempDir(), "outside.txt")
	writeFile(t, outside, []byte("outside"))

	if err := os.Symlink(filepath.Join(ws, "real.txt"), filepath.Join(ws, "link.txt")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(ws, "outlink.txt")); err != nil {
		t.Fatal(err)
	}

	for _, src := range []string{
		"link.txt",
		"outlink.txt",
		filepath.Join(ws, "link.txt"),
		filepath.Join(ws, "outlink.txt"),
	} {
		if _, err := delivery.Create(ws, src, dest); err == nil {
			t.Errorf("Create accepted symlink source %q", src)
		} else if !errors.Is(err, delivery.ErrSymlink) {
			t.Errorf("Create(%q) error = %v, want ErrSymlink", src, err)
		}
	}
	if entries := dirEntries(t, dest); len(entries) != 0 {
		t.Fatalf("destination was modified on rejected sources: %v", entries)
	}
}

func TestRejectsSymlinkParent(t *testing.T) {
	ws := t.TempDir()
	dest := t.TempDir()
	outsideDir := filepath.Join(t.TempDir(), "outside")
	writeFile(t, filepath.Join(ws, "realdir", "f.txt"), []byte("inside"))
	writeFile(t, filepath.Join(outsideDir, "escape.txt"), []byte("escaped"))

	if err := os.Symlink(filepath.Join(ws, "realdir"), filepath.Join(ws, "linkdir")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(ws, "escapedir")); err != nil {
		t.Fatal(err)
	}

	for _, src := range []string{
		"linkdir/f.txt",
		filepath.Join(ws, "linkdir", "f.txt"),
		"escapedir/escape.txt",
		filepath.Join(ws, "escapedir", "escape.txt"),
	} {
		if _, err := delivery.Create(ws, src, dest); err == nil {
			t.Errorf("Create accepted source through symlink parent %q", src)
		} else if !errors.Is(err, delivery.ErrSymlink) {
			t.Errorf("Create(%q) error = %v, want ErrSymlink", src, err)
		}
	}
	if entries := dirEntries(t, dest); len(entries) != 0 {
		t.Fatalf("destination was modified on rejected sources: %v", entries)
	}
}

func TestRejectsDirectoryAndSpecialFiles(t *testing.T) {
	ws := t.TempDir()
	dest := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}

	if _, err := delivery.Create(ws, "dir", dest); err == nil {
		t.Fatalf("Create accepted a directory")
	} else if !errors.Is(err, delivery.ErrNotRegular) {
		t.Fatalf("directory error = %v, want ErrNotRegular", err)
	}

	fifo := filepath.Join(ws, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	if _, err := delivery.Create(ws, "pipe", dest); err == nil {
		t.Fatalf("Create accepted a FIFO")
	} else if !errors.Is(err, delivery.ErrNotRegular) {
		t.Fatalf("FIFO error = %v, want ErrNotRegular", err)
	}

	if entries := dirEntries(t, dest); len(entries) != 0 {
		t.Fatalf("destination was modified on rejected sources: %v", entries)
	}
}

func TestRejectsHardLinkedSource(t *testing.T) {
	ws := t.TempDir()
	dest := t.TempDir()
	original := filepath.Join(ws, "a.txt")
	writeFile(t, original, []byte("hard linked"))
	linked := filepath.Join(ws, "b.txt")
	if err := os.Link(original, linked); err != nil {
		t.Skipf("hard links unsupported: %v", err)
	}

	for _, src := range []string{"a.txt", "b.txt"} {
		if _, err := delivery.Create(ws, src, dest); err == nil {
			t.Errorf("Create accepted hard-linked source %q", src)
		} else if !errors.Is(err, delivery.ErrHardLink) {
			t.Errorf("Create(%q) error = %v, want ErrHardLink", src, err)
		}
	}
	if entries := dirEntries(t, dest); len(entries) != 0 {
		t.Fatalf("destination was modified on rejected sources: %v", entries)
	}
}

func TestOversizeRejectedAndTempCleaned(t *testing.T) {
	ws := t.TempDir()
	dest := t.TempDir()
	writeFile(t, filepath.Join(ws, "big.bin"), []byte("123456789"))
	writeFile(t, filepath.Join(ws, "exact.bin"), []byte("12345678"))

	if delivery.DefaultMaxSize != 64<<20 {
		t.Fatalf("DefaultMaxSize = %d, want %d", delivery.DefaultMaxSize, 64<<20)
	}
	if _, err := delivery.CreateWithLimit(ws, "big.bin", dest, 8); err == nil {
		t.Fatalf("CreateWithLimit accepted oversize file")
	} else if !errors.Is(err, delivery.ErrTooLarge) {
		t.Fatalf("oversize error = %v, want ErrTooLarge", err)
	}
	if entries := dirEntries(t, dest); len(entries) != 0 {
		t.Fatalf("destination has leftovers after oversize failure: %v", entries)
	}

	snap, err := delivery.CreateWithLimit(ws, "exact.bin", dest, 8)
	if err != nil {
		t.Fatalf("CreateWithLimit at exact limit: %v", err)
	}
	if err := delivery.Verify(snap, dest); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	if _, err := delivery.CreateWithLimit(ws, "exact.bin", dest, 0); err == nil {
		t.Fatalf("CreateWithLimit accepted zero limit")
	}
	if _, err := delivery.CreateWithLimit(ws, "exact.bin", dest, -1); err == nil {
		t.Fatalf("CreateWithLimit accepted negative limit")
	}
}

func TestDestinationNotClobbered(t *testing.T) {
	ws := t.TempDir()
	dest := t.TempDir()
	writeFile(t, filepath.Join(ws, "src.txt"), []byte("snapshot me"))

	sentinel := filepath.Join(dest, "keep.txt")
	writeFile(t, sentinel, []byte("do not touch"))
	tempish := filepath.Join(dest, ".snapshot-preexisting.tmp")
	writeFile(t, tempish, []byte("also keep"))
	before := dirEntries(t, dest)

	snap := mustCreate(t, ws, "src.txt", dest)
	if err := delivery.Verify(snap, dest); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	for path, want := range map[string]string{
		sentinel: "do not touch",
		tempish:  "also keep",
	} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read sentinel: %v", err)
		}
		if string(got) != want {
			t.Fatalf("sentinel %s clobbered: %q", path, got)
		}
	}
	after := dirEntries(t, dest)
	if len(after) != len(before)+1 {
		t.Fatalf("destination entries = %d, want %d", len(after), len(before)+1)
	}
	for _, entry := range after {
		if strings.HasPrefix(entry.Name(), ".snapshot-") && strings.HasSuffix(entry.Name(), ".tmp") && entry.Name() != ".snapshot-preexisting.tmp" {
			t.Fatalf("temp file left behind: %s", entry.Name())
		}
	}

	// A destination path that is an existing regular file must be rejected
	// without modifying that file.
	if _, err := delivery.Create(ws, "src.txt", sentinel); err == nil {
		t.Fatalf("Create accepted a regular file as destinationDir")
	}
	got, err := os.ReadFile(sentinel)
	if err != nil {
		t.Fatalf("read sentinel: %v", err)
	}
	if string(got) != "do not touch" {
		t.Fatalf("regular-file destination was modified: %q", got)
	}

	// A symlink used as the final destination component is rejected.
	realDest := t.TempDir()
	linkDest := filepath.Join(t.TempDir(), "destlink")
	if err := os.Symlink(realDest, linkDest); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := delivery.Create(ws, "src.txt", linkDest); err == nil {
		t.Fatalf("Create accepted symlinked destination")
	} else if !errors.Is(err, delivery.ErrSymlink) {
		t.Fatalf("symlink destination error = %v, want ErrSymlink", err)
	}
	if entries := dirEntries(t, realDest); len(entries) != 0 {
		t.Fatalf("symlink destination target was modified: %v", entries)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	setup := func(t *testing.T) (ws, dest string, snap delivery.Snapshot) {
		t.Helper()
		ws = t.TempDir()
		dest = t.TempDir()
		writeFile(t, filepath.Join(ws, "file.txt"), []byte("immutable content"))
		snap = mustCreate(t, ws, "file.txt", dest)
		return ws, dest, snap
	}

	t.Run("same-size content tamper", func(t *testing.T) {
		_, dest, snap := setup(t)
		stored := storedPath(dest, snap)
		if err := os.Chmod(stored, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stored, []byte("IMMUTABLE CONTENT"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := delivery.Verify(snap, dest); err == nil {
			t.Fatalf("Verify accepted tampered content")
		} else if !errors.Is(err, delivery.ErrHashMismatch) {
			t.Fatalf("tamper error = %v, want ErrHashMismatch", err)
		}
	})

	t.Run("append changes size", func(t *testing.T) {
		_, dest, snap := setup(t)
		stored := storedPath(dest, snap)
		if err := os.Chmod(stored, 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(stored, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if err := delivery.Verify(snap, dest); err == nil {
			t.Fatalf("Verify accepted appended file")
		} else if !errors.Is(err, delivery.ErrSizeMismatch) {
			t.Fatalf("append error = %v, want ErrSizeMismatch", err)
		}
	})

	t.Run("truncate changes size", func(t *testing.T) {
		_, dest, snap := setup(t)
		stored := storedPath(dest, snap)
		if err := os.Chmod(stored, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(stored, snap.Size-1); err != nil {
			t.Fatal(err)
		}
		if err := delivery.Verify(snap, dest); err == nil {
			t.Fatalf("Verify accepted truncated file")
		} else if !errors.Is(err, delivery.ErrSizeMismatch) {
			t.Fatalf("truncate error = %v, want ErrSizeMismatch", err)
		}
	})

	t.Run("deleted stored file", func(t *testing.T) {
		_, dest, snap := setup(t)
		if err := os.Remove(storedPath(dest, snap)); err != nil {
			t.Fatal(err)
		}
		if err := delivery.Verify(snap, dest); err == nil {
			t.Fatalf("Verify accepted missing stored file")
		}
	})

	t.Run("stored file replaced by symlink", func(t *testing.T) {
		_, dest, snap := setup(t)
		stored := storedPath(dest, snap)
		other := filepath.Join(dest, "other.bin")
		if err := os.Remove(stored); err != nil {
			t.Fatal(err)
		}
		writeFile(t, other, []byte("immutable content"))
		if err := os.Symlink(other, stored); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		if err := delivery.Verify(snap, dest); err == nil {
			t.Fatalf("Verify accepted symlinked stored file")
		} else if !errors.Is(err, delivery.ErrSymlink) {
			t.Fatalf("symlink tamper error = %v, want ErrSymlink", err)
		}
	})

	t.Run("stored file hard linked", func(t *testing.T) {
		_, dest, snap := setup(t)
		extra := filepath.Join(dest, "extra-link.bin")
		if err := os.Link(storedPath(dest, snap), extra); err != nil {
			t.Skipf("hard links unsupported: %v", err)
		}
		if err := delivery.Verify(snap, dest); err == nil {
			t.Fatalf("Verify accepted hard-linked stored file")
		} else if !errors.Is(err, delivery.ErrHardLink) {
			t.Fatalf("hard-link tamper error = %v, want ErrHardLink", err)
		}
	})

	t.Run("snapshot fields mismatch", func(t *testing.T) {
		_, dest, snap := setup(t)
		badHash := snap
		badHash.SHA256 = strings.Repeat("0", 64)
		if err := delivery.Verify(badHash, dest); !errors.Is(err, delivery.ErrHashMismatch) {
			t.Fatalf("wrong hash error = %v, want ErrHashMismatch", err)
		}
		badSize := snap
		badSize.Size++
		if err := delivery.Verify(badSize, dest); !errors.Is(err, delivery.ErrSizeMismatch) {
			t.Fatalf("wrong size error = %v, want ErrSizeMismatch", err)
		}
		upperHash := snap
		upperHash.SHA256 = strings.ToUpper(snap.SHA256)
		if err := delivery.Verify(upperHash, dest); err != nil {
			t.Fatalf("uppercase SHA256 rejected: %v", err)
		}
	})

	t.Run("invalid stored paths", func(t *testing.T) {
		_, dest, snap := setup(t)
		for _, p := range []string{"", "/etc/hosts", "../outside.bin", "sub/../../outside.bin", "."} {
			bad := snap
			bad.StoredPath = p
			if err := delivery.Verify(bad, dest); err == nil {
				t.Errorf("Verify accepted StoredPath %q", p)
			}
		}
		badSource := snap
		badSource.SourcePath = "../escape.txt"
		if err := delivery.Verify(badSource, dest); err == nil {
			t.Errorf("Verify accepted traversal SourcePath")
		}
		badDest := t.TempDir()
		badDest = filepath.Join(badDest, "missing")
		if err := delivery.Verify(snap, badDest); err == nil {
			t.Errorf("Verify accepted missing destination")
		}
		if err := delivery.Verify(snap, ""); err == nil {
			t.Errorf("Verify accepted empty destination")
		}
	})
}

func TestHashFile(t *testing.T) {
	dir := t.TempDir()
	data := []byte("hash me please")
	path := filepath.Join(dir, "f.bin")
	writeFile(t, path, data)

	size, digest, err := delivery.HashFile(path)
	if err != nil {
		t.Fatalf("HashFile: %v", err)
	}
	if size != int64(len(data)) || digest != shaHex(data) {
		t.Fatalf("HashFile = (%d, %s), want (%d, %s)", size, digest, len(data), shaHex(data))
	}

	if _, _, err := delivery.HashFile(""); err == nil {
		t.Fatalf("HashFile accepted empty path")
	}
	if _, _, err := delivery.HashFile(filepath.Join(dir, "missing")); err == nil {
		t.Fatalf("HashFile accepted missing path")
	}
	if _, _, err := delivery.HashFile(dir); err == nil {
		t.Fatalf("HashFile accepted directory")
	} else if !errors.Is(err, delivery.ErrNotRegular) {
		t.Fatalf("directory error = %v, want ErrNotRegular", err)
	}

	link := filepath.Join(dir, "link.bin")
	if err := os.Symlink(path, link); err == nil {
		if _, _, err := delivery.HashFile(link); err == nil {
			t.Fatalf("HashFile accepted symlink")
		} else if !errors.Is(err, delivery.ErrSymlink) {
			t.Fatalf("symlink error = %v, want ErrSymlink", err)
		}
	}

	if err := os.WriteFile(path, []byte("changed bytes!"), 0o644); err != nil {
		t.Fatal(err)
	}
	size, digest, err = delivery.HashFile(path)
	if err != nil {
		t.Fatalf("HashFile after mutation: %v", err)
	}
	if size != int64(len("changed bytes!")) || digest != shaHex([]byte("changed bytes!")) {
		t.Fatalf("HashFile after mutation = (%d, %s)", size, digest)
	}
}

func TestInvalidArguments(t *testing.T) {
	ws := t.TempDir()
	dest := t.TempDir()
	writeFile(t, filepath.Join(ws, "src.txt"), []byte("x"))

	if _, err := delivery.Create("", "src.txt", dest); err == nil {
		t.Errorf("Create accepted empty workspaceRoot")
	}
	if _, err := delivery.Create(ws, "", dest); err == nil {
		t.Errorf("Create accepted empty sourcePath")
	}
	if _, err := delivery.Create(ws, "src.txt", ""); err == nil {
		t.Errorf("Create accepted empty destinationDir")
	}
	if _, err := delivery.Create(filepath.Join(ws, "missing"), "src.txt", dest); err == nil {
		t.Errorf("Create accepted missing workspaceRoot")
	}
	if _, err := delivery.Create(filepath.Join(ws, "src.txt"), "src.txt", dest); err == nil {
		t.Errorf("Create accepted file as workspaceRoot")
	}
	for _, src := range []string{".", "sub/..", "./"} {
		if _, err := delivery.Create(ws, src, dest); err == nil {
			t.Errorf("Create accepted non-file source %q", src)
		}
	}

	// Missing destination is created with nested components.
	created := filepath.Join(t.TempDir(), "a", "b", "c")
	snap, err := delivery.Create(ws, "src.txt", created)
	if err != nil {
		t.Fatalf("Create with missing destination: %v", err)
	}
	if err := delivery.Verify(snap, created); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// A destination whose ancestor is a regular file is rejected.
	badDest := filepath.Join(dest, "not-a-dir", "child")
	writeFile(t, filepath.Join(dest, "not-a-dir"), []byte("file"))
	if _, err := delivery.Create(ws, "src.txt", badDest); err == nil {
		t.Fatalf("Create accepted destination under regular file")
	}
}
