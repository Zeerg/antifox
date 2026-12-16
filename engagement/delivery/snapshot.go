// Package delivery stores immutable snapshots of workspace files for later
// completion-manifest persistence.
//
// A snapshot is a read-only copy of one regular file, stored under a unique
// content-derived name in a destination directory. Snapshot.SourcePath is
// relative to the workspace root, StoredPath is relative to the destination
// directory, and Size/SHA256 describe the bytes stored in the snapshot (not
// the current contents of the source). All paths stored in Snapshot are
// slash-separated so manifests remain portable.
//
// The package intentionally uses only the standard library and does not import
// any AntiFox packages, touch databases, or use the network.
package delivery

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	// DefaultMaxSize is the default maximum source file size accepted by Create.
	DefaultMaxSize int64 = 64 << 20 // 64 MiB

	snapshotNamePrefix = "snap-"
	snapshotNameSuffix = ".bin"
	tempPattern        = ".snapshot-*.tmp"
)

var (
	ErrInvalidPath      = errors.New("delivery: invalid path")
	ErrTraversal        = errors.New("delivery: path traversal is not allowed")
	ErrOutsideWorkspace = errors.New("delivery: source is outside workspace")
	ErrSymlink          = errors.New("delivery: symlinks are not allowed")
	ErrNotRegular       = errors.New("delivery: not a regular file")
	ErrHardLink         = errors.New("delivery: hard-linked files are not allowed")
	ErrTooLarge         = errors.New("delivery: source exceeds maximum snapshot size")
	ErrSizeMismatch     = errors.New("delivery: stored snapshot size mismatch")
	ErrHashMismatch     = errors.New("delivery: stored snapshot hash mismatch")
)

// Snapshot describes an immutable stored copy of a workspace file.
//
// SourcePath is relative to the workspace root that was passed to Create.
// StoredPath is relative to the destination directory that was passed to
// Create. Size is the number of bytes in the stored file and SHA256 is the
// lowercase hex SHA-256 digest of those bytes.
type Snapshot struct {
	SourcePath string `json:"source_path"`
	StoredPath string `json:"stored_path"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256"`
}

// Create copies sourcePath into an immutable snapshot in destinationDir using
// DefaultMaxSize as the maximum accepted source size.
//
// workspaceRoot must be an existing directory. sourcePath may be relative to
// workspaceRoot or absolute, but must resolve to a regular, non-symlinked,
// non-hard-linked file inside workspaceRoot. destinationDir must already be a
// directory or be creatable as one; it is never allowed to contain symlinks at
// its final component.
func Create(workspaceRoot, sourcePath, destinationDir string) (Snapshot, error) {
	return CreateWithLimit(workspaceRoot, sourcePath, destinationDir, DefaultMaxSize)
}

// CreateWithLimit behaves like Create but rejects source files larger than
// maxBytes. maxBytes must be positive.
func CreateWithLimit(workspaceRoot, sourcePath, destinationDir string, maxBytes int64) (Snapshot, error) {
	if workspaceRoot == "" || sourcePath == "" || destinationDir == "" {
		return Snapshot{}, fmt.Errorf("%w: workspace root, source path, and destination must be non-empty", ErrInvalidPath)
	}
	if maxBytes <= 0 {
		return Snapshot{}, fmt.Errorf("%w: max bytes must be positive", ErrInvalidPath)
	}

	rootAlias, rootCanon, err := resolveWorkspaceRoot(workspaceRoot)
	if err != nil {
		return Snapshot{}, err
	}

	relSource, sourceAbs, sourceLstat, err := resolveSource(rootAlias, rootCanon, sourcePath)
	if err != nil {
		return Snapshot{}, err
	}
	if sourceLstat.Size() > maxBytes {
		return Snapshot{}, fmt.Errorf("%w: %d bytes > %d bytes", ErrTooLarge, sourceLstat.Size(), maxBytes)
	}

	src, srcInfo, err := openRegularNoFollow(sourceAbs, sourceLstat, true)
	if err != nil {
		return Snapshot{}, err
	}
	defer src.Close()

	if srcInfo.Size() > maxBytes {
		return Snapshot{}, fmt.Errorf("%w: %d bytes > %d bytes", ErrTooLarge, srcInfo.Size(), maxBytes)
	}

	destCanon, err := ensureDestination(destinationDir)
	if err != nil {
		return Snapshot{}, err
	}

	tmp, err := os.CreateTemp(destCanon, tempPattern)
	if err != nil {
		return Snapshot{}, fmt.Errorf("delivery: create temp snapshot: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	hasher := sha256.New()
	var reader io.Reader = src
	if maxBytes < math.MaxInt64 {
		reader = io.LimitReader(src, maxBytes+1)
	}
	written, err := io.Copy(io.MultiWriter(tmp, hasher), reader)
	if err != nil {
		return Snapshot{}, fmt.Errorf("delivery: copy source: %w", err)
	}
	if written > maxBytes {
		return Snapshot{}, fmt.Errorf("%w: > %d bytes", ErrTooLarge, maxBytes)
	}
	if written != srcInfo.Size() {
		return Snapshot{}, fmt.Errorf("delivery: source changed size while copying (stat %d, read %d)", srcInfo.Size(), written)
	}

	digest := hex.EncodeToString(hasher.Sum(nil))
	if err := tmp.Chmod(0o444); err != nil {
		return Snapshot{}, fmt.Errorf("delivery: mark snapshot read-only: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return Snapshot{}, fmt.Errorf("delivery: sync snapshot: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return Snapshot{}, fmt.Errorf("delivery: close snapshot: %w", err)
	}

	finalBase, err := chooseFinalName(destCanon, digest)
	if err != nil {
		return Snapshot{}, err
	}
	finalAbs := filepath.Join(destCanon, finalBase)
	if err := os.Rename(tmpName, finalAbs); err != nil {
		return Snapshot{}, fmt.Errorf("delivery: install snapshot: %w", err)
	}
	committed = true
	syncDir(destCanon)

	return Snapshot{
		SourcePath: filepath.ToSlash(relSource),
		StoredPath: finalBase,
		Size:       written,
		SHA256:     digest,
	}, nil
}

// Verify checks that the stored snapshot file identified by s still exists as a
// regular, non-symlinked, non-hard-linked file under destinationDir and that
// its size and SHA-256 match s. It never reads the original source file.
func Verify(s Snapshot, destinationDir string) error {
	if destinationDir == "" {
		return fmt.Errorf("%w: destination must be non-empty", ErrInvalidPath)
	}
	if s.SourcePath == "" || filepath.IsAbs(s.SourcePath) || hasTraversal(s.SourcePath) {
		return fmt.Errorf("%w: invalid source path %q", ErrInvalidPath, s.SourcePath)
	}
	if s.StoredPath == "" {
		return fmt.Errorf("%w: stored path must be non-empty", ErrInvalidPath)
	}
	if s.Size < 0 {
		return fmt.Errorf("%w: negative snapshot size", ErrInvalidPath)
	}
	expected, err := normalizeSHA256(s.SHA256)
	if err != nil {
		return err
	}

	destCanon, err := canonicalExistingDir(destinationDir)
	if err != nil {
		return err
	}
	storedAbs, storedLstat, err := resolveRegularUnder(destCanon, filepath.FromSlash(s.StoredPath))
	if err != nil {
		return err
	}
	if storedLstat.Size() != s.Size {
		return fmt.Errorf("%w: expected %d bytes, stored file has %d", ErrSizeMismatch, s.Size, storedLstat.Size())
	}

	f, info, err := openRegularNoFollow(storedAbs, storedLstat, true)
	if err != nil {
		return err
	}
	defer f.Close()

	actualSize, actualHash, err := hashReader(f)
	if err != nil {
		return fmt.Errorf("delivery: hash stored snapshot: %w", err)
	}
	if actualSize != s.Size {
		return fmt.Errorf("%w: expected %d bytes, read %d", ErrSizeMismatch, s.Size, actualSize)
	}
	if info.Size() != s.Size {
		return fmt.Errorf("%w: expected %d bytes, file stat has %d", ErrSizeMismatch, s.Size, info.Size())
	}
	if actualHash != expected {
		return fmt.Errorf("%w: expected %s, got %s", ErrHashMismatch, expected, actualHash)
	}
	return nil
}

// HashFile returns the size and lowercase hex SHA-256 digest of a regular,
// non-symlinked file. It does not modify path.
func HashFile(path string) (size int64, sha256hex string, err error) {
	if path == "" {
		return 0, "", fmt.Errorf("%w: path must be non-empty", ErrInvalidPath)
	}
	f, _, err := openRegularNoFollow(path, nil, false)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()

	size, digest, err := hashReader(f)
	if err != nil {
		return 0, "", fmt.Errorf("delivery: hash %q: %w", path, err)
	}
	return size, digest, nil
}

func hashReader(r io.Reader) (int64, string, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func normalizeSHA256(value string) (string, error) {
	if len(value) != sha256.Size*2 {
		return "", fmt.Errorf("%w: invalid sha256 %q", ErrInvalidPath, value)
	}
	if _, err := hex.DecodeString(value); err != nil {
		return "", fmt.Errorf("%w: invalid sha256 %q", ErrInvalidPath, value)
	}
	return strings.ToLower(value), nil
}

func resolveWorkspaceRoot(path string) (alias, canon string, err error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", "", fmt.Errorf("delivery: resolve workspace root: %w", err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", "", fmt.Errorf("delivery: workspace root: %w", err)
	}
	if !info.IsDir() {
		return "", "", fmt.Errorf("delivery: workspace root %q is not a directory", path)
	}
	canon, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return "", "", fmt.Errorf("delivery: resolve workspace root symlinks: %w", err)
	}
	info, err = os.Stat(canon)
	if err != nil {
		return "", "", fmt.Errorf("delivery: workspace root: %w", err)
	}
	if !info.IsDir() {
		return "", "", fmt.Errorf("delivery: workspace root %q is not a directory", path)
	}
	return abs, canon, nil
}

// canonicalExistingDir validates that path is an existing directory whose final
// component is not a symlink, returning its canonical absolute path.
func canonicalExistingDir(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%w: directory must be non-empty", ErrInvalidPath)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("delivery: resolve directory: %w", err)
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return "", fmt.Errorf("delivery: directory %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: directory %q is a symlink", ErrSymlink, path)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("delivery: %q is not a directory", path)
	}
	canon, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("delivery: resolve directory symlinks: %w", err)
	}
	return canon, nil
}

// ensureDestination returns the canonical destination directory, creating it
// if needed. The final component itself may not be a symlink.
func ensureDestination(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%w: destination must be non-empty", ErrInvalidPath)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("delivery: resolve destination: %w", err)
	}
	if info, err := os.Lstat(abs); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: destination %q is a symlink", ErrSymlink, path)
		}
		if !info.IsDir() {
			return "", fmt.Errorf("delivery: destination %q is not a directory", path)
		}
		canon, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return "", fmt.Errorf("delivery: resolve destination symlinks: %w", err)
		}
		return canon, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("delivery: destination %q: %w", path, err)
	}

	// Find the nearest existing ancestor and make sure it is a directory before
	// creating the missing chain.
	ancestor := filepath.Dir(abs)
	for {
		info, err := os.Stat(ancestor)
		if err == nil {
			if !info.IsDir() {
				return "", fmt.Errorf("delivery: destination ancestor %q is not a directory", ancestor)
			}
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("delivery: destination ancestor %q: %w", ancestor, err)
		}
		next := filepath.Dir(ancestor)
		if next == ancestor {
			return "", fmt.Errorf("delivery: cannot locate an existing ancestor for %q", path)
		}
		ancestor = next
	}

	if err := os.MkdirAll(abs, 0o700); err != nil {
		return "", fmt.Errorf("delivery: create destination: %w", err)
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return "", fmt.Errorf("delivery: destination %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: destination %q is a symlink", ErrSymlink, path)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("delivery: destination %q is not a directory", path)
	}
	canon, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("delivery: resolve destination symlinks: %w", err)
	}
	return canon, nil
}

// resolveSource validates sourcePath and resolves it to a regular file inside
// rootCanon, returning the workspace-relative path and absolute path.
func resolveSource(rootAlias, rootCanon, sourcePath string) (rel, abs string, info os.FileInfo, err error) {
	if strings.ContainsRune(sourcePath, '\x00') {
		return "", "", nil, fmt.Errorf("%w: path contains NUL", ErrInvalidPath)
	}
	if hasTraversal(sourcePath) {
		return "", "", nil, fmt.Errorf("%w: %q", ErrTraversal, sourcePath)
	}

	if filepath.IsAbs(sourcePath) {
		clean := filepath.Clean(sourcePath)
		var candidate string
		if r, relErr := filepath.Rel(rootAlias, clean); relErr == nil && isInsideRel(r) {
			candidate = r
		} else if r, relErr := filepath.Rel(rootCanon, clean); relErr == nil && isInsideRel(r) {
			candidate = r
		} else {
			return "", "", nil, fmt.Errorf("%w: %q", ErrOutsideWorkspace, sourcePath)
		}
		rel = candidate
	} else {
		rel = filepath.Clean(sourcePath)
		if !isInsideRel(rel) {
			return "", "", nil, fmt.Errorf("%w: %q", ErrInvalidPath, sourcePath)
		}
	}
	if hasTraversal(rel) {
		return "", "", nil, fmt.Errorf("%w: %q", ErrTraversal, rel)
	}

	abs, info, err = resolveRegularUnder(rootCanon, rel)
	if err != nil {
		return "", "", nil, err
	}

	// Defense in depth: the canonical root has no symlinked ancestors relative
	// to itself, but verify the parent and final target really resolve inside
	// the workspace after following any remaining links.
	resolvedParent, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return "", "", nil, fmt.Errorf("delivery: resolve source parent: %w", err)
	}
	if !isWithin(rootCanon, resolvedParent) {
		return "", "", nil, fmt.Errorf("%w: %q", ErrOutsideWorkspace, sourcePath)
	}
	resolvedAbs, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", "", nil, fmt.Errorf("delivery: resolve source: %w", err)
	}
	if resolvedAbs != abs || !isWithin(rootCanon, resolvedAbs) {
		return "", "", nil, fmt.Errorf("%w: %q", ErrSymlink, sourcePath)
	}
	return rel, abs, info, nil
}

// resolveRegularUnder walks rel component-by-component from root using Lstat,
// rejecting absolute paths, traversal, symlinks, non-directory intermediates,
// non-regular final files, and hard-linked files.
func resolveRegularUnder(root, rel string) (string, os.FileInfo, error) {
	if rel == "" {
		return "", nil, fmt.Errorf("%w: empty relative path", ErrInvalidPath)
	}
	if filepath.IsAbs(rel) {
		return "", nil, fmt.Errorf("%w: absolute path %q not allowed here", ErrInvalidPath, rel)
	}
	if hasTraversal(rel) {
		return "", nil, fmt.Errorf("%w: %q", ErrTraversal, rel)
	}
	clean := filepath.Clean(rel)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", nil, fmt.Errorf("%w: %q", ErrInvalidPath, rel)
	}

	parts := strings.Split(clean, string(os.PathSeparator))
	cur := root
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", nil, fmt.Errorf("%w: %q", ErrInvalidPath, rel)
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return "", nil, fmt.Errorf("delivery: inspect %q: %w", rel, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", nil, fmt.Errorf("%w: %q", ErrSymlink, rel)
		}
		if i < len(parts)-1 {
			if !info.IsDir() {
				return "", nil, fmt.Errorf("delivery: %q is not a directory", cur)
			}
			continue
		}
		if !info.Mode().IsRegular() {
			return "", nil, fmt.Errorf("%w: %q (%s)", ErrNotRegular, rel, info.Mode().Type())
		}
		if err := rejectHardLink(info); err != nil {
			return "", nil, fmt.Errorf("%w: %q", err, rel)
		}
		return cur, info, nil
	}
	return "", nil, fmt.Errorf("%w: %q", ErrInvalidPath, rel)
}

func rejectHardLink(info os.FileInfo) error {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
		return ErrHardLink
	}
	return nil
}

// openRegularNoFollow opens path read-only without following a final symlink
// and verifies it is a regular file. When expect is non-nil the opened file
// must be the same file as expect. When rejectLinks is true, hard-linked files
// are refused as well.
func openRegularNoFollow(path string, expect os.FileInfo, rejectLinks bool) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, nil, fmt.Errorf("%w: %s", ErrSymlink, path)
		}
		return nil, nil, fmt.Errorf("delivery: open %q: %w", path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("delivery: stat %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%w: %s", ErrNotRegular, path)
	}
	if expect != nil && !os.SameFile(expect, info) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("delivery: file changed while opening %s", path)
	}
	if rejectLinks {
		if err := rejectHardLink(info); err != nil {
			_ = f.Close()
			return nil, nil, fmt.Errorf("%w: %s", err, path)
		}
	}
	return f, info, nil
}

func chooseFinalName(destDir, digest string) (string, error) {
	prefix := snapshotNamePrefix + digest[:16] + "-"
	for i := 0; i < 32; i++ {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return "", fmt.Errorf("delivery: generate snapshot name: %w", err)
		}
		name := prefix + hex.EncodeToString(nonce[:]) + snapshotNameSuffix
		_, err := os.Lstat(filepath.Join(destDir, name))
		if errors.Is(err, os.ErrNotExist) {
			return name, nil
		}
		if err != nil {
			return "", fmt.Errorf("delivery: check snapshot name: %w", err)
		}
	}
	return "", errors.New("delivery: unable to allocate a unique snapshot name")
}

func syncDir(path string) {
	d, err := os.Open(path)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

func hasTraversal(path string) bool {
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

func isInsideRel(rel string) bool {
	if rel == "" || rel == "." || filepath.IsAbs(rel) {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func isWithin(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel == "." || isInsideRel(rel)
}
