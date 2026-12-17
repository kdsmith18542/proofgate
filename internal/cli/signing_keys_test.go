package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proofgate/internal/evidence"
	"proofgate/internal/sandbox"
)

func publicKeyIDFromFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	key, err := evidence.ParseVerificationKeyPEM(data)
	if err != nil {
		t.Fatalf("parse public key %s: %v", path, err)
	}
	return key.KeyID()
}

func writeKeygenDir(t *testing.T, scheme string) (dir, privatePath, publicPath, keyID string) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "keys-"+scheme)
	args := []string{"keygen", "--out", dir}
	if scheme != "" {
		args = append(args, "--scheme", scheme)
	}
	code, stdout, stderr := runCLI(t, Deps{}, args...)
	if code != ExitOK {
		t.Fatalf("keygen: code=%d out=%s err=%s", code, stdout, stderr)
	}
	if scheme == "hybrid" {
		privatePath = filepath.Join(dir, "hybrid-private.pem")
		publicPath = filepath.Join(dir, "hybrid-public.pem")
	} else {
		privatePath = filepath.Join(dir, "ed25519-private.pem")
		publicPath = filepath.Join(dir, "ed25519-public.pem")
	}
	return dir, privatePath, publicPath, publicKeyIDFromFile(t, publicPath)
}

func TestBundleVerifyKeyRotationAndRevocation(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{
		base:    base,
		image:   testImageDigest,
		runsSet: true,
		runs:    1,
	})
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		return fakeResult(1, "signal"), nil
	})
	_, priv1, pub1Path, id1 := writeKeygenDir(t, "")
	_, _, pub2Path, id2 := writeKeygenDir(t, "")
	_, _, pub3Path, _ := writeKeygenDir(t, "")
	outDir1 := filepath.Join(t.TempDir(), "bundle1")
	code, stdout, stderr := runCLI(t, Deps{Runner: runner}, "verify", "--use-report-image",
		"--report", report, "--repo", repo, "--out", outDir1, "--sign-key", priv1)
	if code != ExitOK {
		t.Fatalf("signed verify: code=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	bundle1 := filepath.Join(outDir1, "bundle.json")

	// Old key alone verifies.
	code, stdout, stderr = runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundle1, "--public-key", pub1Path)
	if code != ExitOK || !strings.Contains(stdout, "Signature: VERIFIED") || !strings.Contains(stdout, id1) {
		t.Fatalf("single key verify: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}

	// Rotation set (new + old) verifies and reports the key that actually verified.
	code, stdout, stderr = runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundle1,
		"--public-key", pub2Path, "--public-key", pub1Path)
	if code != ExitOK || !strings.Contains(stdout, "Signature: VERIFIED") || !strings.Contains(stdout, id1) {
		t.Fatalf("rotation verify: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	// Unrelated keys fail.
	code, _, stderr = runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundle1,
		"--public-key", pub2Path, "--public-key", pub3Path)
	if code != ExitError || !strings.Contains(stderr, "FAILED") {
		t.Fatalf("wrong rotation keys: code=%d stderr=%s", code, stderr)
	}

	// Revocation by flag rejects the signing key, with one or multiple keys.
	for _, pubArgs := range [][]string{{pub1Path}, {pub2Path, pub1Path}} {
		args := []string{"bundle", "verify", "--bundle", bundle1, "--revoked-key-id", id1}
		for _, p := range pubArgs {
			args = append(args, "--public-key", p)
		}
		code, _, stderr = runCLI(t, Deps{}, args...)
		if code != ExitError || !strings.Contains(stderr, "revoked") {
			t.Fatalf("revoked verify %v: code=%d stderr=%s", pubArgs, code, stderr)
		}
	}
	// Revoking an unrelated key does not block verification.
	code, stdout, stderr = runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundle1,
		"--public-key", pub2Path, "--public-key", pub1Path, "--revoked-key-id", id2)
	if code != ExitOK || !strings.Contains(stdout, "Signature: VERIFIED") {
		t.Fatalf("unrelated revoked verify: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}

	// Revocation file accepts comments/blank lines and rejects malformed IDs.
	revFile := filepath.Join(t.TempDir(), "revoked.txt")
	content := "# revoked keys\n\n" + id1 + "\n"
	if err := os.WriteFile(revFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundle1,
		"--public-key", pub1Path, "--revoked-keys-file", revFile)
	if code != ExitError || !strings.Contains(stderr, "revoked") {
		t.Fatalf("revoked file verify: code=%d stderr=%s", code, stderr)
	}
	badFile := filepath.Join(t.TempDir(), "bad.txt")
	if err := os.WriteFile(badFile, []byte("not-a-key-id\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundle1,
		"--public-key", pub1Path, "--revoked-keys-file", badFile)
	if code != ExitError || !strings.Contains(stderr, "line 1") || !strings.Contains(stderr, "64 lowercase hex") {
		t.Fatalf("bad revocation file: code=%d stderr=%s", code, stderr)
	}
	// Revocation flags require a public key.
	code, _, stderr = runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundle1, "--revoked-key-id", id1)
	if code != ExitError || !strings.Contains(stderr, "require at least one --public-key") {
		t.Fatalf("revoked without key: code=%d stderr=%s", code, stderr)
	}
	code, _, stderr = runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundle1,
		"--public-key", pub1Path, "--revoked-key-id", "NOT-HEX")
	if code != ExitError || !strings.Contains(stderr, "64 lowercase hex") {
		t.Fatalf("malformed revoked id: code=%d stderr=%s", code, stderr)
	}
	code, _, stderr = runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundle1,
		"--public-key", pub1Path, "--revoked-keys-file", filepath.Join(t.TempDir(), "missing.txt"))
	if code != ExitError || !strings.Contains(stderr, "read revoked keys file") {
		t.Fatalf("missing revocation file: code=%d stderr=%s", code, stderr)
	}

	// Hybrid signing key participates in the same rotation/revocation flow;
	// cross-scheme-only keys never verify it.
	_, privHybrid, pubHybridPath, hybridID := writeKeygenDir(t, "hybrid")
	outDirHybrid := filepath.Join(t.TempDir(), "bundle-hybrid")
	code, stdout, stderr = runCLI(t, Deps{Runner: runner}, "verify", "--use-report-image",
		"--report", report, "--repo", repo, "--out", outDirHybrid, "--sign-key", privHybrid)
	if code != ExitOK {
		t.Fatalf("hybrid signed verify: code=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	bundleHybrid := filepath.Join(outDirHybrid, "bundle.json")
	code, stdout, stderr = runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundleHybrid,
		"--public-key", pub1Path, "--public-key", pubHybridPath)
	if code != ExitOK || !strings.Contains(stdout, "hybrid Ed25519 + ML-DSA-65") || !strings.Contains(stdout, hybridID) {
		t.Fatalf("hybrid rotation verify: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	code, _, stderr = runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundleHybrid, "--public-key", pub1Path)
	if code != ExitError || !strings.Contains(stderr, "FAILED") {
		t.Fatalf("hybrid cross-scheme verify: code=%d stderr=%s", code, stderr)
	}
	code, _, stderr = runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundleHybrid,
		"--public-key", pubHybridPath, "--revoked-key-id", hybridID)
	if code != ExitError || !strings.Contains(stderr, "revoked") {
		t.Fatalf("hybrid revoked verify: code=%d stderr=%s", code, stderr)
	}
}
