package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

var windowsReservedNames = map[string]struct{}{
	"CON": {}, "PRN": {}, "AUX": {}, "NUL": {},
	"COM1": {}, "COM2": {}, "COM3": {}, "COM4": {}, "COM5": {}, "COM6": {}, "COM7": {}, "COM8": {}, "COM9": {},
	"LPT1": {}, "LPT2": {}, "LPT3": {}, "LPT4": {}, "LPT5": {}, "LPT6": {}, "LPT7": {}, "LPT8": {}, "LPT9": {},
}

// Write validates the sealed bundle and writes the run logs, bundle.md and
// finally bundle.json into dir.
//
// Validation is strict and happens before any write: schema, bundle ID,
// relative paths, artifact/file consistency (SHA-256 and size), and refusal to
// follow symlinks inside the output directory. Logs are written first, then
// bundle.md, then bundle.json last as the commit point. Each file is written
// via a temporary file in the destination directory and an atomic rename.
//
// Existing files at the same paths are replaced. Unrelated files are left
// alone. A stale bundle.json is removed before the other outputs are written
// so a failed rewrite cannot leave an old bundle that looks like the result of
// this call. If an I/O error interrupts the write, the error reports how many
// files were written and says the directory may be partial.
func (b *Built) Write(dir string) error {
	if b == nil || b.Bundle == nil {
		return errors.New("evidence: cannot write a nil built bundle")
	}
	if strings.TrimSpace(dir) == "" {
		return errors.New("evidence: output directory must not be empty")
	}
	bundle := b.Bundle
	if err := Validate(bundle); err != nil {
		return fmt.Errorf("evidence: refusing to write invalid bundle: %w", err)
	}
	id, err := ComputeBundleID(bundle)
	if err != nil {
		return fmt.Errorf("evidence: compute bundle id before writing: %w", err)
	}
	if bundle.BundleID == "" {
		return errors.New("evidence: refusing to write an unsealed bundle (bundle_id is empty); call Seal first")
	}
	if bundle.BundleID != id {
		return fmt.Errorf("evidence: refusing to write a bundle whose bundle_id %q does not match its content %q", bundle.BundleID, id)
	}

	// Validate every output path and every file/artifact pairing before any
	// filesystem change.
	artifacts := make(map[string]modelArtifactView, len(bundle.Artifacts))
	for _, a := range bundle.Artifacts {
		if _, err := safeRelativeOutputPath(a.Path); err != nil {
			return fmt.Errorf("evidence: unsafe artifact path %q: %w", a.Path, err)
		}
		if _, dup := artifacts[a.Path]; dup {
			return fmt.Errorf("evidence: duplicate artifact path %q", a.Path)
		}
		artifacts[a.Path] = modelArtifactView{sha256: a.SHA256, size: a.SizeBytes}
	}
	filePaths := make([]string, 0, len(b.Files))
	seenFold := make(map[string]string, len(b.Files))
	for p, data := range b.Files {
		if _, err := safeRelativeOutputPath(p); err != nil {
			return fmt.Errorf("evidence: unsafe log output path %q: %w", p, err)
		}
		if p == bundleJSONName || p == bundleMDName {
			return fmt.Errorf("evidence: output file %q collides with a reserved bundle filename", p)
		}
		fold := strings.ToLower(p)
		if other, dup := seenFold[fold]; dup {
			return fmt.Errorf("evidence: output paths %q and %q collide on case-insensitive filesystems", p, other)
		}
		seenFold[fold] = p
		art, declared := artifacts[p]
		if !declared {
			return fmt.Errorf("evidence: file %q is not declared in bundle artifacts", p)
		}
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != art.sha256 {
			return fmt.Errorf("evidence: file %q SHA-256 %s does not match artifact %s", p, got, art.sha256)
		}
		if int64(len(data)) != art.size {
			return fmt.Errorf("evidence: file %q size %d does not match artifact size %d", p, len(data), art.size)
		}
		filePaths = append(filePaths, p)
	}
	sort.Strings(filePaths)

	absDir, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("evidence: resolve output directory: %w", err)
	}
	if info, statErr := os.Lstat(absDir); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("evidence: refusing to write into symlinked output directory %q", absDir)
		}
		if !info.IsDir() {
			return fmt.Errorf("evidence: output path %q is not a directory", absDir)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("evidence: inspect output directory %q: %w", absDir, statErr)
	}
	if err := os.MkdirAll(absDir, 0o755); err != nil {
		return fmt.Errorf("evidence: create output directory %q: %w", absDir, err)
	}

	// Ensure all output directories exist without following symlinks below the
	// output root, and reject symlinked bundle files.
	dirs := map[string]struct{}{}
	for _, p := range filePaths {
		dirs[path.Dir(p)] = struct{}{}
	}
	dirList := make([]string, 0, len(dirs))
	for d := range dirs {
		dirList = append(dirList, d)
	}
	sort.Strings(dirList)
	for _, d := range dirList {
		if err := ensureSafeParents(absDir, d); err != nil {
			return fmt.Errorf("evidence: unsafe output directory: %w", err)
		}
	}
	for _, name := range []string{bundleMDName, bundleJSONName} {
		target := filepath.Join(absDir, name)
		if info, statErr := os.Lstat(target); statErr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("evidence: refusing to write through symlinked bundle file %q", target)
			}
			if info.IsDir() {
				return fmt.Errorf("evidence: output file %q is a directory", target)
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("evidence: inspect %q: %w", target, statErr)
		}
	}
	// Remove the old commit point before rewriting so a partial write cannot
	// leave a stale bundle.json that looks current.
	if err := os.Remove(filepath.Join(absDir, bundleJSONName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("evidence: remove stale bundle.json: %w", err)
	}

	written := 0
	fail := func(what string, err error) error {
		return fmt.Errorf("evidence: %s failed after writing %d file(s); output directory %q may be partial: %w", what, written, absDir, err)
	}
	for _, p := range filePaths {
		dest := filepath.Join(absDir, filepath.FromSlash(p))
		if err := ensureSafeParents(absDir, path.Dir(p)); err != nil {
			return fail("creating output directory for "+p, err)
		}
		if err := writeFileAtomic(dest, b.Files[p], 0o644); err != nil {
			return fail("writing "+p, err)
		}
		written++
	}

	md := []byte(RenderMarkdown(bundle))
	if err := writeFileAtomic(filepath.Join(absDir, bundleMDName), md, 0o644); err != nil {
		return fail("writing "+bundleMDName, err)
	}
	written++

	raw, err := Marshal(bundle)
	if err != nil {
		return fail("marshalling bundle.json", err)
	}
	if err := writeFileAtomic(filepath.Join(absDir, bundleJSONName), raw, 0o644); err != nil {
		return fail("writing "+bundleJSONName, err)
	}
	written++
	return nil
}

// modelArtifactView is the small subset of artifact metadata needed to check
// files against their declarations without importing another package.
type modelArtifactView struct {
	sha256 string
	size   int64
}

// safeRelativeOutputPath validates a slash-separated output path and rejects
// absolute paths, traversal, backslashes, Windows-reserved names and control
// characters. It is deliberately cross-platform: a path accepted on Linux must
// also be safe if the same bundle directory is copied to Windows.
func safeRelativeOutputPath(p string) ([]string, error) {
	if p == "" {
		return nil, errors.New("path is empty")
	}
	if !utf8Valid(p) {
		return nil, errors.New("path is not valid UTF-8")
	}
	if strings.ContainsAny(p, "\\\x00") {
		return nil, errors.New("path must use forward slashes and contain no NUL bytes")
	}
	if strings.HasPrefix(p, "/") || path.IsAbs(p) {
		return nil, errors.New("path must be relative")
	}
	if path.Clean(p) != p {
		return nil, errors.New("path is not clean")
	}
	segments := strings.Split(p, "/")
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return nil, fmt.Errorf("unsafe path segment %q", seg)
		}
		if strings.ContainsAny(seg, "<>:\"|?*") {
			return nil, fmt.Errorf("path segment %q contains a forbidden character", seg)
		}
		for _, r := range seg {
			if r < 0x20 || r == 0x7f {
				return nil, fmt.Errorf("path segment %q contains a control character", seg)
			}
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return nil, fmt.Errorf("path segment %q must not end with a dot or space", seg)
		}
		base := strings.ToUpper(strings.SplitN(seg, ".", 2)[0])
		if _, reserved := windowsReservedNames[base]; reserved {
			return nil, fmt.Errorf("path segment %q is a reserved Windows device name", seg)
		}
	}
	return segments, nil
}

func utf8Valid(s string) bool {
	return strings.ToValidUTF8(s, "\uFFFD") == s
}

// ensureSafeParents creates the directories in relDir below root one segment at
// a time. It refuses to traverse a symlink or a non-directory, so a planted
// link below the output directory cannot redirect writes elsewhere.
func ensureSafeParents(root, relDir string) error {
	if relDir == "." || relDir == "" {
		return nil
	}
	clean := path.Clean(relDir)
	if clean != relDir || strings.HasPrefix(relDir, "/") || strings.Contains(relDir, "\\") {
		return fmt.Errorf("unsafe directory path %q", relDir)
	}
	cur := root
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("unsafe directory segment %q", seg)
		}
		cur = filepath.Join(cur, seg)
		info, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			if mkErr := os.Mkdir(cur, 0o755); mkErr != nil {
				if !errors.Is(mkErr, os.ErrExist) {
					return fmt.Errorf("create output directory %q: %w", cur, mkErr)
				}
				continue
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect output directory %q: %w", cur, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to follow symlinked directory %q", cur)
		}
		if !info.IsDir() {
			return fmt.Errorf("%q exists and is not a directory", cur)
		}
	}
	return nil
}

// writeFileAtomic writes data to a temporary file in the destination directory
// and renames it over path.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".proofgate-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}
