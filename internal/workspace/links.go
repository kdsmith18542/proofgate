package workspace

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unicode/utf8"
)

const (
	maxSnapshotLinks = 10_000
	maxLinkTarget    = 1024 // bytes
	// maxLinkHops limits the links followed to resolve one link. It matches
	// the limit os.Root applies, and also stops loops.
	maxLinkHops = 8
)

// linksSupported is false on Windows, where creating links needs extra
// privileges and Docker does not mount them reliably.
var linksSupported = runtime.GOOS != "windows"

// snapshotLinks collects the symbolic links of an archive. They are created
// only after every file and directory has been written, so extraction never
// writes through a link.
type snapshotLinks struct {
	paths   []string          // in archive order
	targets map[string]string // link path to target
}

// add validates the link at clean, a path accepted by safeArchivePath, and
// records it for create.
func (l *snapshotLinks) add(clean, target string) error {
	if !linksSupported {
		return fmt.Errorf("%w: %q is a symbolic link", ErrLinksUnsupported, clean)
	}
	if len(l.paths) >= maxSnapshotLinks {
		return fmt.Errorf("%w: more than %d symbolic links", ErrSnapshotLimit, maxSnapshotLinks)
	}
	if _, ok := l.targets[clean]; ok {
		return fmt.Errorf("%w: %q appears more than once", ErrUnsafeArchive, clean)
	}
	switch {
	case target == "":
		return fmt.Errorf("%w: symbolic link %q has no target", ErrUnsafeArchive, clean)
	case len(target) > maxLinkTarget:
		return fmt.Errorf("%w: symbolic link %q has a target longer than %d bytes", ErrUnsafeArchive, clean, maxLinkTarget)
	case !utf8.ValidString(target) || strings.ContainsAny(target, "\x00\\"):
		return fmt.Errorf("%w: symbolic link %q has a target with invalid characters: %q", ErrUnsafeArchive, clean, target)
	case strings.HasPrefix(target, "/"):
		return fmt.Errorf("%w: symbolic link %q has the absolute target %q", ErrUnsafeArchive, clean, target)
	}
	if l.targets == nil {
		l.targets = make(map[string]string)
	}
	l.targets[clean] = target
	l.paths = append(l.paths, clean)
	return nil
}

// check resolves the link at name one path component at a time, as a kernel
// does, following other links in the archive. Cleaning the target as text is
// not enough: after a link to a directory, ".." leads to that directory's
// parent. The link is refused if any step leaves the snapshot. A target that
// does not exist is allowed.
func (l *snapshotLinks) check(name string) error {
	target := l.targets[name]
	var dir []string
	if parent := path.Dir(name); parent != "." {
		dir = strings.Split(parent, "/")
	}
	pending := strings.Split(target, "/")
	hops := 1
	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			if len(dir) == 0 {
				return fmt.Errorf("%w: symbolic link %q points outside the repository: %q", ErrUnsafeArchive, name, target)
			}
			dir = dir[:len(dir)-1]
			continue
		}
		next, ok := l.targets[strings.Join(append(dir, part), "/")]
		if !ok {
			dir = append(dir, part)
			continue
		}
		hops++
		if hops > maxLinkHops {
			return fmt.Errorf("%w: symbolic link %q is part of a loop or follows more than %d links: %q", ErrUnsafeArchive, name, maxLinkHops, target)
		}
		pending = append(strings.Split(next, "/"), pending...)
	}
	return nil
}

// create checks every collected link and then creates them under dir.
func (l *snapshotLinks) create(ctx context.Context, dir string) error {
	if len(l.paths) == 0 {
		return nil
	}
	for _, name := range l.paths {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("extract snapshot: %w", err)
		}
		if err := l.check(name); err != nil {
			return err
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open snapshot directory: %w", err)
	}
	defer root.Close()
	for _, name := range l.paths {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("extract snapshot: %w", err)
		}
		if err := makeRealParents(root, name); err != nil {
			return err
		}
		if _, err := root.Lstat(filepath.FromSlash(name)); err == nil {
			return fmt.Errorf("%w: symbolic link %q conflicts with another entry", ErrUnsafeArchive, name)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("check snapshot link %q: %w", name, err)
		}
		if err := root.Symlink(l.targets[name], filepath.FromSlash(name)); err != nil {
			return fmt.Errorf("create snapshot link %q: %w", name, err)
		}
	}
	// Resolve each link again on the real filesystem, which may ignore case or
	// normalise names. os.Root fails if resolution leaves the snapshot.
	for _, name := range l.paths {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("extract snapshot: %w", err)
		}
		_, err := root.Stat(filepath.FromSlash(name))
		if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			return fmt.Errorf("%w: symbolic link %q cannot be resolved inside the repository: %v", ErrUnsafeArchive, name, err)
		}
	}
	return nil
}

// makeRealParents creates the missing parent directories of name and refuses a
// parent that is not a directory, such as an earlier link.
func makeRealParents(root *os.Root, name string) error {
	for i, r := range name {
		if r != '/' {
			continue
		}
		parent := filepath.FromSlash(name[:i])
		info, err := root.Lstat(parent)
		if errors.Is(err, fs.ErrNotExist) {
			if err := root.Mkdir(parent, 0o755); err != nil {
				return fmt.Errorf("create parent directory for %q: %w", name, err)
			}
			// Mkdir is subject to umask.
			if err := root.Chmod(parent, 0o755); err != nil {
				return fmt.Errorf("set snapshot directory permissions %q: %w", parent, err)
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("check parent directory for %q: %w", name, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("%w: the parent of symbolic link %q is not a directory", ErrUnsafeArchive, name)
		}
	}
	return nil
}
