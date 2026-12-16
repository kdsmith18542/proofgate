package workspace

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func newGitRepo(t *testing.T) (dir, base, head string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not available")
	}
	dir = t.TempDir()
	runGit(t, dir, "init", "-b", "main")
	runGit(t, dir, "config", "user.name", "ProofGate Test")
	runGit(t, dir, "config", "user.email", "proofgate-test@example.invalid")
	runGit(t, dir, "config", "commit.gpgsign", "false")
	runGit(t, dir, "config", "core.autocrlf", "false")

	mustWrite(t, filepath.Join(dir, "README.md"), []byte("base revision\n"), 0o644)
	mustWrite(t, filepath.Join(dir, "pkg", "value.txt"), []byte("base value\n"), 0o644)
	runGit(t, dir, "add", "-A")
	runGit(t, dir, "commit", "-m", "base")
	base = runGit(t, dir, "rev-parse", "HEAD")

	mustWrite(t, filepath.Join(dir, "README.md"), []byte("patched revision\n"), 0o644)
	mustWrite(t, filepath.Join(dir, "new.txt"), []byte("only in patch\n"), 0o644)
	runGit(t, dir, "add", "-A")
	runGit(t, dir, "commit", "-m", "patch")
	head = runGit(t, dir, "rev-parse", "HEAD")

	// An uncommitted change must never leak into a snapshot.
	mustWrite(t, filepath.Join(dir, "README.md"), []byte("dirty working tree\n"), 0o644)
	return dir, base, head
}

func mustWrite(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestPrepareExportsExactCommitsWithoutTouchingWorkingTree(t *testing.T) {
	repo, base, head := newGitRepo(t)
	ctx := context.Background()

	baseSnap, err := Prepare(ctx, repo, base[:7]) // abbreviated commit must resolve and record full id
	if err != nil {
		t.Fatalf("Prepare(base): %v", err)
	}
	if baseSnap.Commit != base {
		t.Fatalf("resolved commit = %q, want %q", baseSnap.Commit, base)
	}
	if got := readFile(t, filepath.Join(baseSnap.Dir, "README.md")); got != "base revision\n" {
		t.Fatalf("base README = %q", got)
	}
	if got := readFile(t, filepath.Join(baseSnap.Dir, "pkg", "value.txt")); got != "base value\n" {
		t.Fatalf("base value = %q", got)
	}
	if _, err := os.Stat(filepath.Join(baseSnap.Dir, "new.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("base snapshot unexpectedly contains new.txt (err=%v)", err)
	}
	if _, err := os.Stat(filepath.Join(baseSnap.Dir, ".git")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("snapshot must not contain .git (err=%v)", err)
	}
	if got := readFile(t, filepath.Join(repo, "README.md")); got != "dirty working tree\n" {
		t.Fatalf("source working tree was modified: %q", got)
	}

	headSnap, err := Prepare(ctx, repo, head)
	if err != nil {
		t.Fatalf("Prepare(head): %v", err)
	}
	if got := readFile(t, filepath.Join(headSnap.Dir, "README.md")); got != "patched revision\n" {
		t.Fatalf("head README = %q", got)
	}
	if got := readFile(t, filepath.Join(headSnap.Dir, "new.txt")); got != "only in patch\n" {
		t.Fatalf("head new.txt = %q", got)
	}

	baseDir, headDir := baseSnap.Dir, headSnap.Dir
	if err := baseSnap.Cleanup(); err != nil {
		t.Fatalf("Cleanup(base): %v", err)
	}
	if _, err := os.Stat(baseDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("base snapshot still exists after cleanup (err=%v)", err)
	}
	if err := baseSnap.Cleanup(); err != nil { // idempotent
		t.Errorf("second Cleanup(base): %v", err)
	}
	if err := headSnap.Cleanup(); err != nil {
		t.Fatalf("Cleanup(head): %v", err)
	}
	if _, err := os.Stat(headDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("head snapshot still exists after cleanup (err=%v)", err)
	}
}

func TestPrepareErrors(t *testing.T) {
	repo, _, head := newGitRepo(t)
	ctx := context.Background()

	if _, err := Prepare(ctx, filepath.Join(repo, "missing-repo"), head); !errors.Is(err, ErrInvalidRepoPath) {
		t.Errorf("missing repo: got %v, want ErrInvalidRepoPath", err)
	}
	file := filepath.Join(repo, "README.md")
	if _, err := Prepare(ctx, file, head); !errors.Is(err, ErrInvalidRepoPath) {
		t.Errorf("file repo: got %v, want ErrInvalidRepoPath", err)
	}
	for _, bad := range []string{"", "HEAD", "ABCDEF0", "abc", "xyz1234", "1234567;rm -rf /", strings.Repeat("a", 65)} {
		if _, err := Prepare(ctx, repo, bad); !errors.Is(err, ErrInvalidCommit) {
			t.Errorf("commit %q: got %v, want ErrInvalidCommit", bad, err)
		}
	}
	missing := strings.Repeat("deadbeef", 5)
	if _, err := Prepare(ctx, repo, missing); !errors.Is(err, ErrCommitNotFound) {
		t.Errorf("unknown commit: got %v, want ErrCommitNotFound", err)
	}
}

func TestSafeArchivePath(t *testing.T) {
	valid := map[string]string{
		"README.md":          "README.md",
		"pkg/value.txt":      "pkg/value.txt",
		"dir/sub/":           "dir/sub",
		"./dotfile":          "", // leading "./" is not clean => rejected below, so do not include here
		"a b/c d.txt":        "a b/c d.txt",
		"unicode-é/file.txt": "unicode-é/file.txt",
	}
	// Remove the deliberately dubious entry: a "./" prefix is rejected because
	// git archive never produces it.
	delete(valid, "./dotfile")
	for in, want := range valid {
		got, err := safeArchivePath(in)
		if err != nil || got != want {
			t.Errorf("safeArchivePath(%q) = (%q, %v), want %q", in, got, err, want)
		}
	}
	invalid := []string{
		"",
		"/etc/passwd",
		"../escape",
		"a/../../escape",
		"a/..",
		"a\\b",
		"a/./b",
		"a//b",
		"bad\x00name",
	}
	for _, in := range invalid {
		if got, err := safeArchivePath(in); err == nil {
			t.Errorf("safeArchivePath(%q) = %q, want error", in, got)
		}
	}
}

type tarEntry struct {
	name     string
	typeflag byte
	body     string
	linkname string
	mode     int64
}

func tarBytes(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		mode := e.mode
		if mode == 0 {
			mode = 0o644
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: e.typeflag,
			Mode:     mode,
			Size:     int64(len(e.body)),
			Linkname: e.linkname,
		}
		if e.typeflag == 0 {
			hdr.Typeflag = tar.TypeReg
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestExtractTarRejectsUnsafeEntries(t *testing.T) {
	cases := map[string][]tarEntry{
		"traversal":        {{name: "../escape.txt", body: "x"}},
		"nested traversal": {{name: "a/../../escape.txt", body: "x"}},
		"absolute":         {{name: "/tmp/escape.txt", body: "x"}},
		"backslash":        {{name: "a\\b.txt", body: "x"}},
		"symlink":          {{name: "link", typeflag: tar.TypeSymlink, linkname: "../../etc/passwd"}},
		"hardlink":         {{name: "link", typeflag: tar.TypeLink, linkname: "target"}},
		"fifo":             {{name: "pipe", typeflag: tar.TypeFifo}},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			err := extractTar(context.Background(), root, bytes.NewReader(tarBytes(t, entries)), defaultArchiveLimits)
			if err == nil || !errors.Is(err, ErrUnsafeArchive) {
				t.Fatalf("extractTar error = %v, want ErrUnsafeArchive", err)
			}
			// Nothing may have been written outside the root.
			if _, statErr := os.Stat(filepath.Join(filepath.Dir(root), "escape.txt")); statErr == nil {
				t.Fatal("archive escaped the snapshot root")
			}
		})
	}
}

func TestExtractTarExtractsRegularFilesAndDirectories(t *testing.T) {
	root := t.TempDir()
	entries := []tarEntry{
		{name: "dir/", typeflag: tar.TypeDir, mode: 0o700},
		{name: "dir/file.txt", body: "hello\n", mode: 0o600},
		{name: "run.sh", body: "#!/bin/sh\n", mode: 0o755},
	}
	if err := extractTar(context.Background(), root, bytes.NewReader(tarBytes(t, entries)), defaultArchiveLimits); err != nil {
		t.Fatalf("extractTar: %v", err)
	}
	if got := readFile(t, filepath.Join(root, "dir", "file.txt")); got != "hello\n" {
		t.Fatalf("file content = %q", got)
	}
	if got := readFile(t, filepath.Join(root, "run.sh")); got != "#!/bin/sh\n" {
		t.Fatalf("script content = %q", got)
	}
	if runtime.GOOS != "windows" {
		for _, p := range []string{filepath.Join(root, "dir"), filepath.Join(root, "dir", "file.txt")} {
			info, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm()&0o004 == 0 {
				t.Errorf("%s mode %o is not world-readable for the container UID", p, info.Mode().Perm())
			}
		}
		scriptInfo, err := os.Stat(filepath.Join(root, "run.sh"))
		if err != nil {
			t.Fatal(err)
		}
		if scriptInfo.Mode().Perm()&0o111 == 0 {
			t.Errorf("executable script lost its executable bit: %o", scriptInfo.Mode().Perm())
		}
	}
}

func TestExtractTarLimits(t *testing.T) {
	big := []tarEntry{{name: "big.bin", body: strings.Repeat("x", 64)}}
	root := t.TempDir()
	err := extractTar(context.Background(), root, bytes.NewReader(tarBytes(t, big)), archiveLimits{maxFiles: 10, maxBytes: 16})
	if !errors.Is(err, ErrSnapshotLimit) {
		t.Fatalf("byte limit error = %v, want ErrSnapshotLimit", err)
	}
	many := []tarEntry{{name: "a", body: "a"}, {name: "b", body: "b"}}
	err = extractTar(context.Background(), root, bytes.NewReader(tarBytes(t, many)), archiveLimits{maxFiles: 1, maxBytes: 100})
	if !errors.Is(err, ErrSnapshotLimit) {
		t.Fatalf("file count limit error = %v, want ErrSnapshotLimit", err)
	}
}

func TestExtractTarRejectsTruncatedInput(t *testing.T) {
	data := tarBytes(t, []tarEntry{{name: "file", body: "0123456789"}})
	// Truncate after the header and some content.
	err := extractTar(context.Background(), t.TempDir(), io.LimitReader(bytes.NewReader(data), int64(len(data)-12)), defaultArchiveLimits)
	if err == nil {
		t.Fatal("truncated tar unexpectedly succeeded")
	}
}

func TestCleanupNilAndEmpty(t *testing.T) {
	var nilSnap *Snapshot
	if err := nilSnap.Cleanup(); err != nil {
		t.Fatalf("nil cleanup: %v", err)
	}
	if err := (&Snapshot{}).Cleanup(); err != nil {
		t.Fatalf("empty cleanup: %v", err)
	}
}
