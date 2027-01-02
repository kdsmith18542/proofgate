// Package workspace turns a commit in a local git repository into a
// read-only snapshot directory for the sandbox.
//
// Prepare never checks out a branch and never modifies the source working
// tree. It resolves the commit with `git rev-parse`, exports exactly that tree
// with `git archive`, and extracts the tar stream itself with conservative
// path, link and size checks. Repository content is data: nothing in it is
// executed on the host.
package workspace

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	// ErrCommitNotFound means the requested commit could not be resolved in the
	// supplied repository. Callers normally map this to needs_information.
	ErrCommitNotFound = errors.New("commit not found")
	// ErrInvalidCommit means the commit string is not 7-64 lowercase hex chars.
	ErrInvalidCommit = errors.New("invalid commit")
	// ErrInvalidRepoPath means the repository path is missing or unreadable.
	ErrInvalidRepoPath = errors.New("invalid repository path")
	// ErrUnsafeArchive means the archive contains a path or entry type that
	// ProofGate refuses to materialise (traversal, absolute path, a symbolic
	// link that leaves the snapshot, hard link, etc.).
	ErrUnsafeArchive = errors.New("unsafe archive")
	// ErrSnapshotLimit means the archive exceeds the file-count or byte cap.
	ErrSnapshotLimit = errors.New("snapshot limit exceeded")
	// ErrLinksUnsupported means the commit contains a symbolic link and this
	// host cannot reproduce it faithfully.
	ErrLinksUnsupported = errors.New("symbolic links are not supported on Windows hosts")
)

const (
	maxSnapshotFiles = 100_000
	maxSnapshotBytes = 1 << 30 // 1 GiB
)

var (
	commitRE      = regexp.MustCompile(`^[a-f0-9]{7,64}$`)
	resolvedRE    = regexp.MustCompile(`^[a-f0-9]{7,64}$`)
	snapshotPerms = os.FileMode(0o755)
)

// Snapshot is a temporary directory containing the exported files of one
// resolved commit. Callers must call Cleanup when finished.
type Snapshot struct {
	Dir    string
	Commit string
}

// Cleanup removes the snapshot directory. It is safe to call more than once
// and on a nil Snapshot.
func (s *Snapshot) Cleanup() error {
	if s == nil || s.Dir == "" {
		return nil
	}
	dir := s.Dir
	s.Dir = ""
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("remove snapshot directory: %w", err)
	}
	return nil
}

type archiveLimits struct {
	maxFiles int
	maxBytes int64
}

var defaultArchiveLimits = archiveLimits{maxFiles: maxSnapshotFiles, maxBytes: maxSnapshotBytes}

// Prepare resolves commit in the git repository at repoPath and exports that
// exact tree into a new temporary snapshot directory. The returned Commit is
// the full resolved object ID recorded in evidence.
//
// The snapshot directory is made world-traversable (0755) and its files
// world-readable (0644, or 0755 for executables) so the sandbox's non-root
// container user can read the read-only bind mount. The directory name is
// random, the snapshot is cleaned up by the caller, and it contains only files
// already tracked in the selected commit.
func Prepare(ctx context.Context, repoPath, commit string) (*Snapshot, error) {
	if repoPath == "" {
		return nil, fmt.Errorf("%w: repository path is empty", ErrInvalidRepoPath)
	}
	absRepo, err := filepath.Abs(repoPath)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve %q: %v", ErrInvalidRepoPath, repoPath, err)
	}
	info, err := os.Stat(absRepo)
	if err != nil {
		return nil, fmt.Errorf("%w: %q: %v", ErrInvalidRepoPath, repoPath, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: %q is not a directory", ErrInvalidRepoPath, repoPath)
	}
	if !commitRE.MatchString(commit) {
		return nil, fmt.Errorf("%w: %q must be 7-64 lowercase hexadecimal characters", ErrInvalidCommit, commit)
	}

	fullCommit, err := resolveCommit(ctx, absRepo, commit)
	if err != nil {
		return nil, err
	}

	dir, err := os.MkdirTemp("", "proofgate-snapshot-*")
	if err != nil {
		return nil, fmt.Errorf("create snapshot directory: %w", err)
	}
	cleanup := func() {
		_ = os.RemoveAll(dir)
	}
	if err := os.Chmod(dir, snapshotPerms); err != nil {
		cleanup()
		return nil, fmt.Errorf("set snapshot directory permissions: %w", err)
	}

	if err := archiveAndExtract(ctx, absRepo, fullCommit, dir, defaultArchiveLimits); err != nil {
		cleanup()
		return nil, err
	}
	return &Snapshot{Dir: dir, Commit: fullCommit}, nil
}

func resolveCommit(ctx context.Context, absRepo, commit string) (string, error) {
	// Distinguish "not a repository" from "commit absent" with a read-only
	// git query. Both use argv, never a shell.
	check := exec.CommandContext(ctx, "git", "-C", absRepo, "rev-parse", "--git-dir")
	var checkErr bytes.Buffer
	check.Stderr = &checkErr
	if err := check.Run(); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("resolve commit: %w", ctx.Err())
		}
		return "", fmt.Errorf("%w: %q is not a usable git repository: %s", ErrInvalidRepoPath, absRepo, strings.TrimSpace(checkErr.String()))
	}
	cmd := exec.CommandContext(ctx, "git", "-C", absRepo, "rev-parse", "--verify", "--quiet", commit+"^{commit}")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("resolve commit: %w", ctx.Err())
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return "", fmt.Errorf("%w: commit %q was not found in %q", ErrCommitNotFound, commit, absRepo)
		}
		return "", fmt.Errorf("run git rev-parse: %w", err)
	}
	full := strings.TrimSpace(stdout.String())
	if !resolvedRE.MatchString(full) {
		return "", fmt.Errorf("%w: git returned an unexpected object id %q", ErrInvalidCommit, full)
	}
	return full, nil
}

func archiveAndExtract(ctx context.Context, absRepo, fullCommit, dir string, limits archiveLimits) error {
	cmd := exec.CommandContext(ctx, "git", "-C", absRepo, "archive", "--format=tar", fullCommit)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("prepare git archive: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start git archive: %w", err)
	}
	extractErr := extractTar(ctx, dir, stdout, limits)
	if extractErr != nil {
		// Unblock and reap git; a partially extracted tree is removed by the caller.
		_ = cmd.Process.Kill()
		_, _ = io.Copy(io.Discard, stdout)
		_ = cmd.Wait()
		return extractErr
	}
	// tar.Reader stops at the end-of-archive marker and may leave git's
	// trailing block padding unread. Drain it before Wait so git cannot block
	// on a full pipe (notably on Windows, where pipe buffers are small).
	_, _ = io.Copy(io.Discard, stdout)
	if err := cmd.Wait(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("git archive: %w", ctx.Err())
		}
		return fmt.Errorf("git archive failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// extractTar materialises a git-archive tar stream under root. It accepts only
// regular files, directories and symbolic links with safe relative paths. Links
// must resolve inside the snapshot and are created last; see snapshotLinks. Hard
// links, devices, sparse entries, absolute paths, traversal and backslashes are
// rejected. File
// modes are normalised to world-readable (0644) or world-executable (0755) so
// the non-root container user can read the snapshot.
func extractTar(ctx context.Context, root string, r io.Reader, limits archiveLimits) error {
	tr := tar.NewReader(r)
	root = filepath.Clean(root)
	rootPrefix := root
	if !strings.HasSuffix(rootPrefix, string(filepath.Separator)) {
		rootPrefix += string(filepath.Separator)
	}
	entries := 0
	var total int64
	var links snapshotLinks

	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("extract snapshot: %w", err)
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return links.create(ctx, root)
		}
		if err != nil {
			return fmt.Errorf("%w: read archive: %v", ErrUnsafeArchive, err)
		}
		entries++
		if entries > limits.maxFiles {
			return fmt.Errorf("%w: more than %d filesystem entries", ErrSnapshotLimit, limits.maxFiles)
		}
		clean, err := safeArchivePath(hdr.Name)
		if err != nil {
			return err
		}
		if clean == "" {
			// The archive record for the root itself; nothing to create.
			continue
		}
		target := filepath.Join(root, filepath.FromSlash(clean))
		if !strings.HasPrefix(target, rootPrefix) {
			return fmt.Errorf("%w: path %q escapes the snapshot root", ErrUnsafeArchive, hdr.Name)
		}
		rel, err := filepath.Rel(root, target)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return fmt.Errorf("%w: path %q escapes the snapshot root", ErrUnsafeArchive, hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeXGlobalHeader, tar.TypeXHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
			// Extended tar metadata (for example git archive's
			// "pax_global_header" entry on some platforms). archive/tar applies
			// the relevant metadata to following entries; the record itself is
			// not a filesystem object and is skipped.
			continue
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return fmt.Errorf("create snapshot directory %q: %w", clean, err)
			}
			// MkdirAll is subject to umask; make sure the container UID can
			// traverse the directory.
			if err := os.Chmod(target, 0o755); err != nil {
				return fmt.Errorf("set snapshot directory permissions %q: %w", clean, err)
			}
		case tar.TypeSymlink:
			if err := links.add(clean, hdr.Linkname); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size < 0 {
				return fmt.Errorf("%w: file %q has a negative size", ErrUnsafeArchive, clean)
			}
			if total > limits.maxBytes-hdr.Size {
				return fmt.Errorf("%w: archive exceeds %d bytes", ErrSnapshotLimit, limits.maxBytes)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return fmt.Errorf("create parent directory for %q: %w", clean, err)
			}
			mode := os.FileMode(0o644)
			if hdr.Mode&0o111 != 0 {
				mode = 0o755
			}
			f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
			if err != nil {
				return fmt.Errorf("create snapshot file %q: %w", clean, err)
			}
			n, copyErr := io.CopyN(f, tr, hdr.Size)
			closeErr := f.Close()
			if copyErr != nil {
				return fmt.Errorf("extract snapshot file %q: %w", clean, copyErr)
			}
			if n != hdr.Size {
				return fmt.Errorf("%w: file %q was shorter than its header", ErrUnsafeArchive, clean)
			}
			if closeErr != nil {
				return fmt.Errorf("close snapshot file %q: %w", clean, closeErr)
			}
			// Do not rely on umask for readability by the container UID.
			if err := os.Chmod(target, mode); err != nil {
				return fmt.Errorf("set snapshot file permissions %q: %w", clean, err)
			}
			total += hdr.Size
		default:
			return fmt.Errorf("%w: entry %q has unsupported tar type %q (only regular files, directories and symbolic links are allowed)", ErrUnsafeArchive, hdr.Name, string(hdr.Typeflag))
		}
	}
}

// safeArchivePath validates one tar entry name and returns its cleaned,
// slash-separated, relative form. An empty result means the root directory
// record, which needs no action.
func safeArchivePath(name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("%w: empty entry name", ErrUnsafeArchive)
	}
	if !utf8.ValidString(name) {
		return "", fmt.Errorf("%w: entry name is not valid UTF-8", ErrUnsafeArchive)
	}
	if strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("%w: entry name contains a NUL byte", ErrUnsafeArchive)
	}
	if strings.ContainsRune(name, '\\') {
		return "", fmt.Errorf("%w: entry %q contains a backslash", ErrUnsafeArchive, name)
	}
	if strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("%w: entry %q has an absolute path", ErrUnsafeArchive, name)
	}
	trimmed := strings.TrimSuffix(name, "/")
	if trimmed == "" || trimmed == "." {
		return "", nil
	}
	clean := path.Clean(trimmed)
	if clean == ".." || strings.HasPrefix(clean, "../") || clean != trimmed {
		return "", fmt.Errorf("%w: entry %q is not a clean relative path", ErrUnsafeArchive, name)
	}
	for _, segment := range strings.Split(clean, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", fmt.Errorf("%w: entry %q contains an unsafe path segment", ErrUnsafeArchive, name)
		}
	}
	return clean, nil
}
