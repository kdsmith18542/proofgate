package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proofgate/internal/evidence"
	"proofgate/internal/model"
)

// TestLiveCLIVerify drives the real CLI dependencies (Docker runner, git
// snapshots, repository, key generation, signing and bundle verification)
// against a locally available alpine image. It is opt-in via
// PROOFGATE_LIVE_IMAGE and is run by the GitHub Actions Docker live-checks job.
// Normal unit tests skip it. Run packages serially (-p 1) because sandbox
// cleanup assertions inspect all containers labelled proofgate.managed=true.
func TestLiveCLIVerify(t *testing.T) {
	image := os.Getenv("PROOFGATE_LIVE_IMAGE")
	if image == "" {
		t.Skip("PROOFGATE_LIVE_IMAGE is not set; live Docker tests are opt-in")
	}
	chdirTemp(t)

	t.Run("patch passes and signed bundle verifies", func(t *testing.T) {
		repo, base, head := newTestRepo(t)
		report := writeTestReport(t, t.TempDir(), reportOptions{
			base:    base,
			head:    head,
			image:   image,
			runsSet: true,
			runs:    2,
			command: []string{"sh", "-c", "if grep -q patched /workspace/README.md; then exit 0; else exit 1; fi"},
		})
		keysDir := filepath.Join(t.TempDir(), "keys")
		code, keyOut, keyErr := runCLI(t, Deps{}, "keygen", "--out", keysDir)
		if code != ExitOK {
			t.Fatalf("keygen exit=%d stdout=%s stderr=%s", code, keyOut, keyErr)
		}
		outDir := filepath.Join(t.TempDir(), "signed-bundle")
		code, stdout, stderr := runCLI(t, Deps{}, "verify",
			"--report", report,
			"--repo", repo,
			"--out", outDir,
			"--sign-key", filepath.Join(keysDir, "ed25519-private.pem"),
		)
		if code != ExitOK {
			t.Fatalf("verify exit=%d, want 0\nstderr:\n%s\nstdout (tail):\n%s", code, stderr, lastLines(stdout, 20))
		}
		if !strings.Contains(stdout, "reproduced") {
			t.Errorf("stdout does not mention reproduced:\n%s", lastLines(stdout, 20))
		}
		raw, err := os.ReadFile(filepath.Join(outDir, "bundle.json"))
		if err != nil {
			t.Fatalf("read bundle: %v", err)
		}
		pubPEM, err := os.ReadFile(filepath.Join(keysDir, "ed25519-public.pem"))
		if err != nil {
			t.Fatal(err)
		}
		pub, err := evidence.ParsePublicKeyPEM(pubPEM)
		if err != nil {
			t.Fatalf("parse public key: %v", err)
		}
		b, err := evidence.VerifyBundleJSON(raw, pub)
		if err != nil {
			t.Fatalf("live bundle signature/ID verification: %v", err)
		}
		if b.Verdict != model.VerdictReproduced || b.PatchCheck == nil || !b.PatchCheck.Passed {
			t.Fatalf("bundle verdict=%s patch=%+v", b.Verdict, b.PatchCheck)
		}
		if len(b.Runs) != 4 {
			t.Fatalf("runs=%d, want 4", len(b.Runs))
		}
		if !strings.HasPrefix(b.Environment.Runner, "docker/") || b.Environment.Network != "disabled" {
			t.Fatalf("environment = %+v", b.Environment)
		}
		for _, run := range b.Runs {
			if run.Outcome != model.OutcomeVulnerableSignal && run.Outcome != model.OutcomeNoVulnerableSignal {
				t.Errorf("unexpected live run outcome: %+v", run)
			}
			if run.LogSHA256 == "" {
				t.Errorf("live run has no log hash: %+v", run)
			}
		}
		for _, artifact := range b.Artifacts {
			if _, err := os.Stat(filepath.Join(outDir, filepath.FromSlash(artifact.Path))); err != nil {
				t.Errorf("live artifact %s missing: %v", artifact.Path, err)
			}
		}
		code, stdout, stderr = runCLI(t, Deps{}, "bundle", "verify",
			"--bundle", filepath.Join(outDir, "bundle.json"),
			"--public-key", filepath.Join(keysDir, "ed25519-public.pem"),
		)
		if code != ExitOK || !strings.Contains(stdout, "Signature: VERIFIED") {
			t.Fatalf("bundle verify exit=%d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
		}
	})

	t.Run("not reproduced exit code and bundle", func(t *testing.T) {
		repo, base, _ := newTestRepo(t)
		report := writeTestReport(t, t.TempDir(), reportOptions{
			base:    base,
			image:   image,
			runsSet: true,
			runs:    1,
			command: []string{"sh", "-c", "exit 0"},
		})
		outDir := filepath.Join(t.TempDir(), "not-reproduced")
		code, stdout, stderr := runCLI(t, Deps{}, "verify", "--report", report, "--repo", repo, "--out", outDir)
		if code != ExitNotReproduced {
			t.Fatalf("verify exit=%d, want %d\nstderr:\n%s\nstdout (tail):\n%s", code, ExitNotReproduced, stderr, lastLines(stdout, 20))
		}
		raw, err := os.ReadFile(filepath.Join(outDir, "bundle.json"))
		if err != nil {
			t.Fatal(err)
		}
		b, err := evidence.VerifyBundleJSON(raw, nil)
		if err != nil {
			t.Fatalf("live bundle verification: %v", err)
		}
		if b.Verdict != model.VerdictNotReproduced || len(b.Runs) != 1 || b.Runs[0].Outcome != model.OutcomeNoVulnerableSignal {
			t.Fatalf("bundle = verdict %s runs %+v", b.Verdict, b.Runs)
		}
	})

	t.Run("timeout is inconclusive and bounded", func(t *testing.T) {
		repo, base, _ := newTestRepo(t)
		report := writeTestReport(t, t.TempDir(), reportOptions{
			base:    base,
			image:   image,
			runsSet: true,
			runs:    1,
			command: []string{"sh", "-c", "sleep 30"},
		})
		cfgPath := filepath.Join(t.TempDir(), "proofgate.yml")
		if err := os.WriteFile(cfgPath, []byte("timeout_seconds: 1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		outDir := filepath.Join(t.TempDir(), "timeout")
		code, stdout, stderr := runCLI(t, Deps{}, "verify", "--report", report, "--repo", repo, "--out", outDir, "--config", cfgPath)
		if code != ExitInconclusive {
			t.Fatalf("verify exit=%d, want %d\nstderr:\n%s\nstdout (tail):\n%s", code, ExitInconclusive, stderr, lastLines(stdout, 20))
		}
		raw, err := os.ReadFile(filepath.Join(outDir, "bundle.json"))
		if err != nil {
			t.Fatal(err)
		}
		b, err := evidence.VerifyBundleJSON(raw, nil)
		if err != nil {
			t.Fatalf("live bundle verification: %v", err)
		}
		if b.Verdict != model.VerdictInconclusive || len(b.Runs) != 1 || b.Runs[0].Outcome != model.OutcomeTimeout || b.Runs[0].ExitCode != -1 {
			t.Fatalf("bundle = verdict %s runs %+v", b.Verdict, b.Runs)
		}
		if b.Environment.Limits == nil || b.Environment.Limits.TimeoutSeconds != 1 {
			t.Fatalf("limits = %+v", b.Environment.Limits)
		}
	})
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
