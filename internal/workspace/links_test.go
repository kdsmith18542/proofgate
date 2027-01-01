package workspace

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func skipWithoutLinks(t *testing.T) {
	t.Helper()
	if !linksSupported {
		t.Skip("symbolic links are refused on this host")
	}
}

func link(name, target string) tarEntry {
	return tarEntry{name: name, typeflag: tar.TypeSymlink, linkname: target}
}

func extract(t *testing.T, root string, entries []tarEntry) error {
	t.Helper()
	return extractTar(context.Background(), root, bytes.NewReader(tarBytes(t, entries)), defaultArchiveLimits)
}

func TestExtractTarCreatesSafeLinks(t *testing.T) {
	skipWithoutLinks(t)
	root := t.TempDir()
	entries := []tarEntry{
		link("first", "dir/file.txt"), // before its target in the archive
		{name: "dir/", typeflag: tar.TypeDir},
		{name: "dir/file.txt", body: "hello\n"},
		link("dir/up", "../first"),
		link("dir/self", "."),
		link("folder", "dir"),
		link("nested/only/link", "../../folder/up"), // parent has no directory entry
		link("through", "folder/../dir/file.txt"),
		link("root", "./"),
		link("dangling", "missing/../also-missing"),
	}
	if err := extract(t, root, entries); err != nil {
		t.Fatalf("extractTar: %v", err)
	}
	for _, name := range []string{"first", "dir/up", "dir/self/file.txt", "folder/file.txt", "nested/only/link", "through", "root/first"} {
		if got := readFile(t, filepath.Join(root, filepath.FromSlash(name))); got != "hello\n" {
			t.Errorf("%s = %q", name, got)
		}
	}
	for _, e := range entries {
		if e.typeflag != tar.TypeSymlink {
			continue
		}
		if got, err := os.Readlink(filepath.Join(root, filepath.FromSlash(e.name))); err != nil || got != e.linkname {
			t.Errorf("Readlink(%s) = %q, %v; want %q", e.name, got, err, e.linkname)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "dangling")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("dangling link: %v, want not exist", err)
	}
	info, err := os.Stat(filepath.Join(root, "nested", "only"))
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("created parent mode = %v, %v; want 0755", info, err)
	}
}

func TestExtractTarRefusesUnsafeLinks(t *testing.T) {
	skipWithoutLinks(t)
	file := func(name string) tarEntry { return tarEntry{name: name, body: "payload"} }
	cases := map[string]struct {
		entries []tarEntry
		want    string
	}{
		"leaves the root":         {[]tarEntry{link("a", "../outside")}, "outside the repository"},
		"leaves and returns":      {[]tarEntry{link("d/a", "../../x/../y")}, "outside the repository"},
		"absolute":                {[]tarEntry{link("a", "/etc/passwd")}, "absolute target"},
		"backslash":               {[]tarEntry{link("a", `..\outside`)}, "invalid characters"},
		"drive path":              {[]tarEntry{link("a", `C:\outside`)}, "invalid characters"},
		"not UTF-8":               {[]tarEntry{link("a", "b\xff")}, "invalid characters"},
		"too long":                {[]tarEntry{link("a", strings.Repeat("b/", maxLinkTarget))}, "longer than"},
		"bad link name":           {[]tarEntry{link("../a", "b")}, "not a clean relative path"},
		"self loop":               {[]tarEntry{link("a", "a")}, "loop"},
		"loop":                    {[]tarEntry{link("a", "b"), link("b", "a")}, "loop"},
		"loop through directory":  {[]tarEntry{link("a", "a/b")}, "loop"},
		"duplicate link":          {[]tarEntry{link("a", "b"), link("a", "c")}, "more than once"},
		"file replaces link":      {[]tarEntry{link("a", "b"), file("a")}, "conflicts"},
		"link replaces file":      {[]tarEntry{file("a"), link("a", "b")}, "conflicts"},
		"directory replaces link": {[]tarEntry{link("a", "b"), {name: "a/", typeflag: tar.TypeDir}}, "conflicts"},
		"file through link":       {[]tarEntry{{name: "b/", typeflag: tar.TypeDir}, link("a", "b"), file("a/x")}, "conflicts"},
		"link through link":       {[]tarEntry{{name: "b/", typeflag: tar.TypeDir}, link("a", "b"), link("a/x", "y")}, "not a directory"},
		"link through file":       {[]tarEntry{file("a"), link("a/x", "y")}, "not a directory"},
		// As text d1/d2/up/../etc is inside, but up leads to the root.
		"parent of a linked directory": {[]tarEntry{
			{name: "d1/d2/", typeflag: tar.TypeDir}, link("d1/d2/up", "../.."), link("a", "d1/d2/up/../outside"),
		}, "outside the repository"},
		"escape through a chain": {[]tarEntry{
			link("d/one", "two"), link("d/two", "../three"), link("three", "d/../.."),
		}, "outside the repository"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			root := filepath.Join(parent, "snapshot")
			if err := os.Mkdir(root, 0o755); err != nil {
				t.Fatal(err)
			}
			err := extract(t, root, tc.entries)
			if !errors.Is(err, ErrUnsafeArchive) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want ErrUnsafeArchive containing %q", err, tc.want)
			}
			if entries, err := os.ReadDir(parent); err != nil || len(entries) != 1 {
				t.Fatalf("files outside the snapshot: %v, %v", entries, err)
			}
			if _, err := os.Lstat(filepath.Join(root, "b", "x")); err == nil {
				t.Fatal("an entry was written through a link")
			}
		})
	}
}

// A later entry must not overwrite the target of an earlier link.
func TestExtractTarDoesNotWriteThroughLinks(t *testing.T) {
	skipWithoutLinks(t)
	root := t.TempDir()
	err := extract(t, root, []tarEntry{
		{name: "target", body: "original", mode: 0o644},
		link("a", "target"),
		{name: "a", body: "replaced", mode: 0o755},
	})
	if !errors.Is(err, ErrUnsafeArchive) {
		t.Fatalf("error = %v, want ErrUnsafeArchive", err)
	}
	if got := readFile(t, filepath.Join(root, "target")); got != "original" {
		t.Fatalf("link target was overwritten: %q", got)
	}
}

func TestExtractTarLinkLimits(t *testing.T) {
	skipWithoutLinks(t)
	chain := func(n int) []tarEntry {
		entries := []tarEntry{{name: "l0", body: "end"}}
		for i := 1; i <= n; i++ {
			entries = append(entries, link(fmt.Sprintf("l%d", i), fmt.Sprintf("l%d", i-1)))
		}
		return entries
	}
	if err := extract(t, t.TempDir(), chain(maxLinkHops)); err != nil {
		t.Errorf("chain of %d links: %v", maxLinkHops, err)
	}
	if err := extract(t, t.TempDir(), chain(maxLinkHops+1)); !errors.Is(err, ErrUnsafeArchive) {
		t.Errorf("chain of %d links: %v, want ErrUnsafeArchive", maxLinkHops+1, err)
	}

	// Each link expands to two uses of the previous one.
	var doubling []tarEntry
	for i := 1; i <= 64; i++ {
		prev := fmt.Sprintf("l%d", i-1)
		doubling = append(doubling, link(fmt.Sprintf("l%d", i), prev+"/"+prev))
	}
	if err := extract(t, t.TempDir(), doubling); !errors.Is(err, ErrUnsafeArchive) {
		t.Errorf("doubling links: %v, want ErrUnsafeArchive", err)
	}

	var links snapshotLinks
	for i := range maxSnapshotLinks {
		if err := links.add(fmt.Sprintf("l%d", i), "x"); err != nil {
			t.Fatal(err)
		}
	}
	if err := links.add("one-more", "x"); !errors.Is(err, ErrSnapshotLimit) {
		t.Errorf("link count: %v, want ErrSnapshotLimit", err)
	}

	two := tarBytes(t, []tarEntry{link("a", "x"), link("b", "x")})
	err := extractTar(context.Background(), t.TempDir(), bytes.NewReader(two), archiveLimits{maxFiles: 1, maxBytes: 100})
	if !errors.Is(err, ErrSnapshotLimit) {
		t.Errorf("entry count: %v, want ErrSnapshotLimit", err)
	}
}

// On a filesystem that ignores case, names that differ as text can be one file.
func TestExtractTarLinksOnCaseInsensitiveFilesystem(t *testing.T) {
	skipWithoutLinks(t)
	probe := t.TempDir()
	mustWrite(t, filepath.Join(probe, "probe"), nil, 0o644)
	if _, err := os.Stat(filepath.Join(probe, "PROBE")); err != nil {
		t.Skip("this filesystem is case-sensitive")
	}
	cases := map[string][]tarEntry{
		"resolution": {
			{name: "d1/d2/", typeflag: tar.TypeDir}, link("d1/d2/up", "../.."), link("a", "d1/d2/UP/../outside"),
		},
		"link through link": {{name: "b/", typeflag: tar.TypeDir}, link("a", "b"), link("A/x", "y")},
		"file through link": {{name: "b/", typeflag: tar.TypeDir}, link("a", "b"), {name: "A/x", body: "x"}},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			if err := extract(t, t.TempDir(), entries); !errors.Is(err, ErrUnsafeArchive) {
				t.Fatalf("error = %v, want ErrUnsafeArchive", err)
			}
		})
	}
}

func TestExtractTarRefusesLinksWhereUnsupported(t *testing.T) {
	old := linksSupported
	linksSupported = false
	t.Cleanup(func() { linksSupported = old })
	root := t.TempDir()
	err := extract(t, root, []tarEntry{link("a", "b")})
	if !errors.Is(err, ErrLinksUnsupported) || !strings.Contains(err.Error(), `"a"`) {
		t.Fatalf("error = %v, want ErrLinksUnsupported naming the link", err)
	}
	if runtime.GOOS == "windows" && old {
		t.Fatal("links must be refused on Windows")
	}
}

// commitLink commits a link without creating it in the working tree, so it
// works on every platform.
func commitLink(t *testing.T, repo string, links map[string]string) string {
	t.Helper()
	for name, target := range links {
		cmd := exec.Command("git", "-C", repo, "hash-object", "-w", "--stdin")
		cmd.Stdin = strings.NewReader(target)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git hash-object: %v", err)
		}
		runGit(t, repo, "update-index", "--add", "--cacheinfo", "120000,"+strings.TrimSpace(string(out))+","+name)
	}
	runGit(t, repo, "commit", "-m", "links")
	return runGit(t, repo, "rev-parse", "HEAD")
}

func TestPrepareLinks(t *testing.T) {
	repo, _, head := newGitRepo(t)
	ctx := context.Background()
	long := strings.Repeat("./", 100) + "value.txt" // needs an extended tar header
	// A submodule is exported as an empty directory.
	runGit(t, repo, "update-index", "--add", "--cacheinfo", "160000,"+head+",module")
	safe := commitLink(t, repo, map[string]string{
		"pkg/long": long, "readme": "README.md", "in-module": "module/file",
	})

	snap, err := Prepare(ctx, repo, safe)
	if !linksSupported {
		if !errors.Is(err, ErrLinksUnsupported) {
			t.Fatalf("Prepare: %v, want ErrLinksUnsupported", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if got := readFile(t, filepath.Join(snap.Dir, "readme")); got != "patched revision\n" {
		t.Errorf("readme = %q", got)
	}
	if got := readFile(t, filepath.Join(snap.Dir, "pkg", "long")); got != "base value\n" {
		t.Errorf("pkg/long = %q", got)
	}

	// Cleanup removes links, never what they point to.
	outside := filepath.Join(t.TempDir(), "keep")
	mustWrite(t, filepath.Join(outside, "file"), []byte("keep"), 0o644)
	if err := os.Symlink(outside, filepath.Join(snap.Dir, "planted")); err != nil {
		t.Fatal(err)
	}
	if err := snap.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if got := readFile(t, filepath.Join(outside, "file")); got != "keep" {
		t.Errorf("Cleanup changed a link target: %q", got)
	}

	t.Setenv("TMPDIR", t.TempDir())
	unsafe := commitLink(t, repo, map[string]string{"pkg/out": "../../secret"})
	if _, err := Prepare(ctx, repo, unsafe); !errors.Is(err, ErrUnsafeArchive) {
		t.Fatalf("Prepare: %v, want ErrUnsafeArchive", err)
	}
	if left, err := os.ReadDir(os.Getenv("TMPDIR")); err != nil || len(left) != 0 {
		t.Errorf("a refused snapshot left files behind: %v, %v", left, err)
	}
}
