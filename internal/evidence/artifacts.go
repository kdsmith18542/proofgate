package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"proofgate/internal/model"
)

// ArtifactCheck reports which declared artifacts were checked on disk.
type ArtifactCheck struct {
	// Verified lists artifact paths whose file matched the declared SHA-256
	// and size.
	Verified []string
	// Missing lists artifact paths with no file beside bundle.json. Their
	// content was not checked.
	Missing []string
}

// VerifyArtifactFiles checks every declared artifact against the file at the
// same relative path under dir (the directory holding bundle.json).
//
// The artifact list is covered by bundle_id and, when present, the signature,
// so once the bundle itself has been verified, a match here ties each log file
// to the signed record. A file whose SHA-256 or size differs, an unsafe or
// duplicate artifact path, a non-regular file, or a path that escapes dir is an
// error. A file that does not exist is reported in Missing and is not an error;
// the caller decides whether missing files are acceptable.
//
// Files are opened through an os.Root, so symlinks and ".." cannot reach
// outside dir, and at most size_bytes+1 bytes are read from each file.
func VerifyArtifactFiles(dir string, artifacts []model.Artifact) (ArtifactCheck, error) {
	var check ArtifactCheck
	if len(artifacts) == 0 {
		return check, nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return check, fmt.Errorf("open bundle directory %q: %w", dir, err)
	}
	defer root.Close()

	seen := make(map[string]struct{}, len(artifacts))
	for _, a := range artifacts {
		if _, err := safeRelativeOutputPath(a.Path); err != nil {
			return check, fmt.Errorf("artifact %q: unsafe path: %w", a.Path, err)
		}
		if a.Path == bundleJSONName || a.Path == bundleMDName {
			return check, fmt.Errorf("artifact %q collides with a reserved bundle filename", a.Path)
		}
		if _, dup := seen[a.Path]; dup {
			return check, fmt.Errorf("artifact %q is declared more than once", a.Path)
		}
		seen[a.Path] = struct{}{}
		if a.SizeBytes < 0 {
			return check, fmt.Errorf("artifact %q: negative size_bytes", a.Path)
		}

		f, err := root.Open(filepath.FromSlash(a.Path))
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				check.Missing = append(check.Missing, a.Path)
				continue
			}
			return check, fmt.Errorf("artifact %q: %w", a.Path, err)
		}
		got, size, err := hashRegularFile(f, a.SizeBytes)
		f.Close()
		if err != nil {
			return check, fmt.Errorf("artifact %q: %w", a.Path, err)
		}
		if size > a.SizeBytes {
			return check, fmt.Errorf("artifact %q: file is larger than the bundle's size_bytes %d", a.Path, a.SizeBytes)
		}
		if size != a.SizeBytes {
			return check, fmt.Errorf("artifact %q: file size %d does not match the bundle's size_bytes %d", a.Path, size, a.SizeBytes)
		}
		if got != a.SHA256 {
			return check, fmt.Errorf("artifact %q: file SHA-256 %s does not match the bundle's %s", a.Path, got, a.SHA256)
		}
		check.Verified = append(check.Verified, a.Path)
	}
	return check, nil
}

func hashRegularFile(f *os.File, declared int64) (string, int64, error) {
	info, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() {
		return "", 0, fmt.Errorf("not a regular file (mode %s)", info.Mode().Type())
	}
	h := sha256.New()
	// Read one byte past the declared size so an oversized file is caught
	// without reading all of it.
	n, err := io.Copy(h, io.LimitReader(f, declared+1))
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
