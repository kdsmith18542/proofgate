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
		code, stdout, stderr := runCLI(t, Deps{}, "verify", "--use-report-image",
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

	t.Run("symbolic links resolve inside the sandbox", func(t *testing.T) {
		repo := t.TempDir()
		git(t, repo, "init", "-b", "main")
		git(t, repo, "config", "user.name", "ProofGate Test")
		git(t, repo, "config", "user.email", "proofgate-test@example.invalid")
		git(t, repo, "config", "commit.gpgsign", "false")
		if err := os.Mkdir(filepath.Join(repo, "versions"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"vulnerable", "patched"} {
			if err := os.WriteFile(filepath.Join(repo, "versions", name), []byte(name+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		// The two commits differ only in where the link "current" points.
		commit := func(target string) string {
			_ = os.Remove(filepath.Join(repo, "current"))
			if err := os.Symlink(target, filepath.Join(repo, "current")); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			git(t, repo, "add", "-A")
			git(t, repo, "commit", "-m", target)
			return git(t, repo, "rev-parse", "HEAD")
		}
		if err := os.Symlink("versions", filepath.Join(repo, "folder")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if err := os.Symlink("missing", filepath.Join(repo, "dangling")); err != nil {
			t.Fatal(err)
		}
		base := commit("folder/vulnerable")
		head := commit("folder/patched")
		report := writeTestReport(t, t.TempDir(), reportOptions{
			base:    base,
			head:    head,
			image:   image,
			runsSet: true,
			runs:    1,
			command: []string{"sh", "-c", `
				test -L current && test -L dangling && test ! -e dangling || exit 9
				if echo changed > current 2>/dev/null; then exit 8; fi
				if grep -q vulnerable current; then exit 1; fi
				grep -q patched current || exit 7`},
		})
		outDir := filepath.Join(t.TempDir(), "links")
		code, stdout, stderr := runCLI(t, Deps{}, "verify", "--use-report-image", "--report", report, "--repo", repo, "--out", outDir)
		if code != ExitOK {
			t.Fatalf("verify exit=%d, want 0\nstderr:\n%s\nstdout (tail):\n%s", code, stderr, lastLines(stdout, 20))
		}
		raw, err := os.ReadFile(filepath.Join(outDir, "bundle.json"))
		if err != nil {
			t.Fatal(err)
		}
		b, err := evidence.VerifyBundleJSON(raw, nil)
		if err != nil {
			t.Fatalf("live bundle verification: %v", err)
		}
		if b.Verdict != model.VerdictReproduced || b.PatchCheck == nil || !b.PatchCheck.Passed {
			t.Fatalf("bundle verdict=%s patch=%+v runs=%+v", b.Verdict, b.PatchCheck, b.Runs)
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
		code, stdout, stderr := runCLI(t, Deps{}, "verify", "--use-report-image", "--report", report, "--repo", repo, "--out", outDir)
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
		code, stdout, stderr := runCLI(t, Deps{}, "verify", "--use-report-image", "--report", report, "--repo", repo, "--out", outDir, "--config", cfgPath)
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

// TestLiveCLIImageBuild verifies the explicit image build path end to end
// against real Docker: a Dockerfile, a Compose service and a devcontainer.json
// each build a local image with network-disabled RUN steps, record the built
// image ID in the bundle, store the redacted build log artifact, and run the
// reproducer in the resulting image.
func TestLiveCLIImageBuild(t *testing.T) {
	image := os.Getenv("PROOFGATE_LIVE_IMAGE")
	if image == "" {
		t.Skip("PROOFGATE_LIVE_IMAGE is not set; live Docker tests are opt-in")
	}
	dockerfileContent := "FROM " + image + "\nRUN printf 'proofgate-image-built\\n' > /built-marker\n"
	command := []string{"sh", "-c", "if grep -q proofgate-image-built /built-marker; then exit 1; else exit 0; fi"}

	cases := []struct {
		name  string
		files map[string]string
		args  func(buildDir string) []string
	}{
		{
			name:  "dockerfile",
			files: map[string]string{"Dockerfile": dockerfileContent},
			args: func(buildDir string) []string {
				return []string{"--dockerfile", filepath.Join(buildDir, "Dockerfile")}
			},
		},
		{
			name: "compose",
			files: map[string]string{
				"Dockerfile":  dockerfileContent,
				"compose.yml": "services:\n  sandbox:\n    build:\n      context: .\n      dockerfile: Dockerfile\n",
			},
			args: func(buildDir string) []string {
				return []string{"--compose-file", filepath.Join(buildDir, "compose.yml"), "--compose-service", "sandbox"}
			},
		},
		{
			name: "devcontainer",
			files: map[string]string{
				"Dockerfile":        dockerfileContent,
				"devcontainer.json": `{"build": {"dockerfile": "Dockerfile", "context": "."}}`,
			},
			args: func(buildDir string) []string {
				return []string{"--devcontainer", filepath.Join(buildDir, "devcontainer.json")}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chdirTemp(t)
			repo, base, _ := newTestRepo(t)
			report := writeTestReport(t, t.TempDir(), reportOptions{
				base:    base,
				runsSet: true,
				runs:    1,
				command: command,
			})
			buildDir := t.TempDir()
			for name, content := range tc.files {
				if err := os.WriteFile(filepath.Join(buildDir, name), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			outDir := filepath.Join(t.TempDir(), "built-bundle")
			args := append([]string{"verify", "--report", report, "--repo", repo, "--out", outDir}, tc.args(buildDir)...)
			code, stdout, stderr := runCLI(t, Deps{}, args...)
			if code != ExitOK {
				t.Fatalf("verify exit=%d, want 0\nstderr:\n%s\nstdout (tail):\n%s", code, lastLines(stderr, 30), lastLines(stdout, 20))
			}
			raw, err := os.ReadFile(filepath.Join(outDir, "bundle.json"))
			if err != nil {
				t.Fatal(err)
			}
			b, err := evidence.VerifyBundleJSON(raw, nil)
			if err != nil {
				t.Fatalf("live built bundle verification: %v", err)
			}
			if b.Verdict != model.VerdictReproduced || len(b.Runs) != 1 {
				t.Fatalf("bundle verdict=%s runs=%+v", b.Verdict, b.Runs)
			}
			if len(b.Subject.BaseImageDigest) != len("sha256:")+64 || !strings.HasPrefix(b.Subject.BaseImageDigest, "sha256:") {
				t.Fatalf("base_image_digest = %q, want built image ID", b.Subject.BaseImageDigest)
			}
			if at := strings.LastIndex(image, "@"); at >= 0 && b.Subject.BaseImageDigest == image[at+1:] {
				t.Fatalf("built image digest unexpectedly equals base image digest %q", b.Subject.BaseImageDigest)
			}
			if _, err := os.Stat(filepath.Join(outDir, "logs", "build.log")); err != nil {
				t.Fatalf("build log artifact missing: %v", err)
			}
			foundBuildArtifact := false
			for _, artifact := range b.Artifacts {
				if artifact.Path == "logs/build.log" {
					foundBuildArtifact = true
				}
			}
			if !foundBuildArtifact {
				t.Fatalf("bundle artifacts missing logs/build.log: %+v", b.Artifacts)
			}
			foundBuildLimit := false
			for _, lim := range b.Limitations {
				if strings.Contains(lim, "built locally from an operator-supplied build definition") {
					foundBuildLimit = true
				}
			}
			if !foundBuildLimit {
				t.Fatalf("build limitation missing: %v", b.Limitations)
			}
			code, stdout, stderr = runCLI(t, Deps{}, "bundle", "verify", "--bundle", filepath.Join(outDir, "bundle.json"))
			if code != ExitOK {
				t.Fatalf("bundle verify exit=%d stdout=%s stderr=%s", code, stdout, stderr)
			}
		})
	}
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
