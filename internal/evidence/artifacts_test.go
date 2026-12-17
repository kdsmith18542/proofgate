package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proofgate/internal/model"
)

func artifactFor(t *testing.T, dir, rel string, data []byte) model.Artifact {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return model.Artifact{Path: rel, SHA256: hex.EncodeToString(sum[:]), MediaType: "text/plain", SizeBytes: int64(len(data))}
}

func TestVerifyArtifactFilesMatchAndMissing(t *testing.T) {
	dir := t.TempDir()
	a := artifactFor(t, dir, "logs/before-1.log", []byte("before\n"))
	b := artifactFor(t, dir, "logs/after-1.log", []byte("after\n"))
	if err := os.Remove(filepath.Join(dir, "logs", "after-1.log")); err != nil {
		t.Fatal(err)
	}
	check, err := VerifyArtifactFiles(dir, []model.Artifact{a, b})
	if err != nil {
		t.Fatalf("VerifyArtifactFiles: %v", err)
	}
	if len(check.Verified) != 1 || check.Verified[0] != a.Path {
		t.Fatalf("verified = %v", check.Verified)
	}
	if len(check.Missing) != 1 || check.Missing[0] != b.Path {
		t.Fatalf("missing = %v", check.Missing)
	}
}

func TestVerifyArtifactFilesRejects(t *testing.T) {
	dir := t.TempDir()
	good := artifactFor(t, dir, "logs/run.log", []byte("hello\n"))
	if err := os.WriteFile(filepath.Join(filepath.Dir(dir), "secret.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		arts []model.Artifact
		want string
	}{
		{"hash mismatch", []model.Artifact{{Path: good.Path, SHA256: strings.Repeat("0", 64), MediaType: "text/plain", SizeBytes: good.SizeBytes}}, "SHA-256"},
		{"short file", []model.Artifact{{Path: good.Path, SHA256: good.SHA256, MediaType: "text/plain", SizeBytes: good.SizeBytes + 5}}, "size"},
		{"long file", []model.Artifact{{Path: good.Path, SHA256: good.SHA256, MediaType: "text/plain", SizeBytes: good.SizeBytes - 1}}, "larger than"},
		{"parent escape", []model.Artifact{{Path: "../secret.txt", SHA256: good.SHA256, MediaType: "text/plain"}}, "unsafe path"},
		{"absolute path", []model.Artifact{{Path: "/etc/passwd", SHA256: good.SHA256, MediaType: "text/plain"}}, "unsafe path"},
		{"unclean path", []model.Artifact{{Path: "logs/../logs/run.log", SHA256: good.SHA256, MediaType: "text/plain"}}, "unsafe path"},
		{"reserved name", []model.Artifact{{Path: "bundle.json", SHA256: good.SHA256, MediaType: "text/plain"}}, "reserved"},
		{"duplicate", []model.Artifact{good, good}, "more than once"},
		{"directory", []model.Artifact{{Path: "logs", SHA256: good.SHA256, MediaType: "text/plain"}}, "regular file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := VerifyArtifactFiles(dir, tc.arts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestVerifyArtifactFilesSymlinkEscape(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.log")
	data := []byte("outside\n")
	if err := os.WriteFile(outside, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "logs", "run.log")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	sum := sha256.Sum256(data)
	art := model.Artifact{Path: "logs/run.log", SHA256: hex.EncodeToString(sum[:]), MediaType: "text/plain", SizeBytes: int64(len(data))}
	if _, err := VerifyArtifactFiles(dir, []model.Artifact{art}); err == nil {
		t.Fatal("symlink escaping the bundle directory was accepted")
	}
}
