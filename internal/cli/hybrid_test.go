package cli

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proofgate/internal/evidence"
	"proofgate/internal/model"
	"proofgate/internal/sandbox"
)

func TestHybridKeygenSignAndBundleVerify(t *testing.T) {
	cwd := chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest})
	keysDir := filepath.Join(cwd, "hybrid-keys")

	code, stdout, stderr := runCLI(t, Deps{}, "keygen", "--out", keysDir, "--scheme", "hybrid")
	if code != ExitOK || !strings.Contains(stdout, "hybrid Ed25519 + ML-DSA-65") || !strings.Contains(stdout, "key id:") {
		t.Fatalf("hybrid keygen: code=%d out=%q err=%q", code, stdout, stderr)
	}
	privatePath := filepath.Join(keysDir, "hybrid-private.pem")
	publicPath := filepath.Join(keysDir, "hybrid-public.pem")
	if info, err := os.Stat(privatePath); err != nil || info.IsDir() {
		t.Fatalf("hybrid private key missing: %v", err)
	}
	if info, err := os.Stat(publicPath); err != nil || info.IsDir() {
		t.Fatalf("hybrid public key missing: %v", err)
	}
	if code, _, _ := runCLI(t, Deps{}, "keygen", "--out", keysDir, "--scheme", "hybrid"); code != ExitError {
		t.Fatalf("hybrid keygen overwrite code=%d, want 1", code)
	}
	if code, _, _ := runCLI(t, Deps{}, "keygen", "--out", filepath.Join(cwd, "bad-scheme"), "--scheme", "rsa"); code != ExitError {
		t.Fatalf("invalid scheme keygen code=%d, want 1", code)
	}

	outDir := filepath.Join(t.TempDir(), "signed-bundle")
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		return fakeResult(1, "signal"), nil
	})
	code, stdout, stderr = runCLI(t, Deps{Runner: runner}, "verify", "--use-report-image", "--report", report, "--repo", repo, "--out", outDir, "--sign-key", privatePath)
	if code != ExitOK {
		t.Fatalf("hybrid signed verify code=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	b := readBundle(t, outDir)
	if b.Signature == nil || b.Signature.Scheme != model.SignatureHybridEd25519MLDSA65 {
		t.Fatalf("signature = %+v", b.Signature)
	}
	if len(b.Signature.KeyID) != 64 {
		t.Fatalf("hybrid key id = %q, want 64 hex chars", b.Signature.KeyID)
	}
	rawSig, err := base64.StdEncoding.DecodeString(b.Signature.SignatureB64)
	if err != nil || len(rawSig) != evidence.HybridSignatureSize {
		t.Fatalf("hybrid signature decoded length=%d err=%v, want %d", len(rawSig), err, evidence.HybridSignatureSize)
	}

	bundlePath := filepath.Join(outDir, "bundle.json")
	code, stdout, stderr = runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundlePath, "--public-key", publicPath)
	if code != ExitOK || !strings.Contains(stdout, "Signature: VERIFIED") || !strings.Contains(stdout, "hybrid Ed25519 + ML-DSA-65") {
		t.Fatalf("hybrid bundle verify: code=%d out=%q err=%q", code, stdout, stderr)
	}
	// Without a public key the signature must be reported as NOT verified.
	code, stdout, stderr = runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundlePath)
	if code != ExitOK || !strings.Contains(stderr, "NOT verified") {
		t.Fatalf("hybrid bundle verify without key: code=%d out=%q err=%q", code, stdout, stderr)
	}

	// A classical Ed25519 key must not verify a hybrid-signed bundle.
	edKeys := filepath.Join(cwd, "ed-keys")
	if code, _, stderr := runCLI(t, Deps{}, "keygen", "--out", edKeys); code != ExitOK {
		t.Fatalf("ed25519 keygen: %s", stderr)
	}
	if code, _, _ := runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundlePath, "--public-key", filepath.Join(edKeys, "ed25519-public.pem")); code != ExitError {
		t.Fatalf("ed25519 public key verified hybrid bundle: code=%d, want 1", code)
	}

	// An Ed25519-signed bundle must not verify with the hybrid public key.
	edOutDir := filepath.Join(t.TempDir(), "ed-signed-bundle")
	code, _, stderr = runCLI(t, Deps{Runner: runner}, "verify", "--use-report-image", "--report", report, "--repo", repo, "--out", edOutDir, "--sign-key", filepath.Join(edKeys, "ed25519-private.pem"))
	if code != ExitOK {
		t.Fatalf("ed25519 signed verify code=%d stderr=%s", code, stderr)
	}
	if code, _, _ := runCLI(t, Deps{}, "bundle", "verify", "--bundle", filepath.Join(edOutDir, "bundle.json"), "--public-key", publicPath); code != ExitError {
		t.Fatalf("hybrid public key verified ed25519 bundle: code=%d, want 1", code)
	}

	// A different hybrid key must fail.
	otherKeys := filepath.Join(cwd, "other-hybrid-keys")
	if code, _, stderr := runCLI(t, Deps{}, "keygen", "--out", otherKeys, "--scheme", "hybrid"); code != ExitOK {
		t.Fatalf("second hybrid keygen: %s", stderr)
	}
	if code, _, _ := runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundlePath, "--public-key", filepath.Join(otherKeys, "hybrid-public.pem")); code != ExitError {
		t.Fatalf("wrong hybrid public key verification code=%d, want 1", code)
	}

	// Tampering with a signed field must fail.
	rawBundle, _ := os.ReadFile(bundlePath)
	tampered := strings.Replace(string(rawBundle), `"verdict": "reproduced"`, `"verdict": "not_reproduced"`, 1)
	if tampered == string(rawBundle) {
		t.Fatal("could not construct tampered bundle")
	}
	tamperedPath := filepath.Join(cwd, "tampered-hybrid.json")
	if err := os.WriteFile(tamperedPath, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, Deps{}, "bundle", "verify", "--bundle", tamperedPath, "--public-key", publicPath); code != ExitError {
		t.Fatalf("tampered hybrid bundle verification code=%d, want 1", code)
	}
}
