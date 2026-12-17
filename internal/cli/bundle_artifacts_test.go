package cli

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"proofgate/internal/sandbox"
)

// writeSignedTestBundle runs a signed verify with the fake runner and returns
// the bundle directory and the public key path.
func writeSignedTestBundle(t *testing.T) (outDir, publicPath string) {
	t.Helper()
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, runsSet: true, runs: 1})
	_, privatePath, publicPath, _ := writeKeygenDir(t, "hybrid")
	outDir = filepath.Join(t.TempDir(), "bundle")
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		return fakeResult(1, "signal"), nil
	})
	code, stdout, stderr := runCLI(t, Deps{Runner: runner}, "verify",
		"--report", report, "--repo", repo, "--image", testImageDigest, "--out", outDir, "--sign-key", privatePath)
	if code != ExitOK {
		t.Fatalf("signed verify code=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	return outDir, publicPath
}

func TestBundleVerifyChecksArtifactFiles(t *testing.T) {
	outDir, publicPath := writeSignedTestBundle(t)
	bundlePath := filepath.Join(outDir, "bundle.json")
	b := readBundle(t, outDir)
	if len(b.Artifacts) == 0 {
		t.Fatal("test bundle has no artifacts")
	}
	n := len(b.Artifacts)

	code, stdout, stderr := runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundlePath, "--public-key", publicPath)
	if code != ExitOK || !strings.Contains(stdout, "Signature: VERIFIED") || !strings.Contains(stdout, "Artifacts: ") {
		t.Fatalf("clean bundle: code=%d out=%q err=%q", code, stdout, stderr)
	}
	if want := "Artifacts: " + strconv.Itoa(n) + " of " + strconv.Itoa(n); !strings.Contains(stdout, want) {
		t.Fatalf("stdout %q missing %q", stdout, want)
	}

	logPath := filepath.Join(outDir, filepath.FromSlash(b.Artifacts[0].Path))
	original, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("edited log fails even with a valid signature", func(t *testing.T) {
		edited := append([]byte(nil), original...)
		edited[0] ^= 0x01
		writeFile(t, logPath, edited)
		defer writeFile(t, logPath, original)
		code, stdout, stderr := runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundlePath, "--public-key", publicPath)
		if code != ExitError || !strings.Contains(stderr, "FAILED") || !strings.Contains(stderr, "SHA-256") {
			t.Fatalf("code=%d out=%q err=%q", code, stdout, stderr)
		}
		// --allow-missing-artifacts never excuses a mismatch.
		code, _, stderr = runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundlePath, "--public-key", publicPath, "--allow-missing-artifacts")
		if code != ExitError || !strings.Contains(stderr, "SHA-256") {
			t.Fatalf("allow-missing should not excuse a mismatch: code=%d err=%q", code, stderr)
		}
	})

	t.Run("appended data fails", func(t *testing.T) {
		writeFile(t, logPath, append(append([]byte(nil), original...), "extra\n"...))
		defer writeFile(t, logPath, original)
		code, _, stderr := runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundlePath)
		if code != ExitError || !strings.Contains(stderr, "larger than") {
			t.Fatalf("code=%d err=%q", code, stderr)
		}
	})

	t.Run("missing log fails unless allowed", func(t *testing.T) {
		if err := os.Remove(logPath); err != nil {
			t.Fatal(err)
		}
		defer writeFile(t, logPath, original)
		code, _, stderr := runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundlePath, "--public-key", publicPath)
		if code != ExitError || !strings.Contains(stderr, "missing") || !strings.Contains(stderr, b.Artifacts[0].Path) {
			t.Fatalf("code=%d err=%q", code, stderr)
		}
		code, stdout, stderr := runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundlePath, "--public-key", publicPath, "--allow-missing-artifacts")
		if code != ExitOK || !strings.Contains(stderr, "NOT checked") || !strings.Contains(stdout, "Artifacts: "+strconv.Itoa(n-1)+" of "+strconv.Itoa(n)) {
			t.Fatalf("allow-missing: code=%d out=%q err=%q", code, stdout, stderr)
		}
	})

	t.Run("symlinked log is refused", func(t *testing.T) {
		outside := filepath.Join(t.TempDir(), "outside.log")
		writeFile(t, outside, original)
		if err := os.Remove(logPath); err != nil {
			t.Fatal(err)
		}
		defer writeFile(t, logPath, original)
		if err := os.Symlink(outside, logPath); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		defer os.Remove(logPath)
		code, _, stderr := runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundlePath)
		if code != ExitError || !strings.Contains(stderr, "FAILED") || !strings.Contains(stderr, b.Artifacts[0].Path) {
			t.Fatalf("code=%d err=%q", code, stderr)
		}
		t.Logf("symlink refusal: %s", strings.TrimSpace(stderr))
	})
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	_ = os.Remove(path)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}
