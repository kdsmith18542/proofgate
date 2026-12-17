package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"proofgate/internal/imagebuild"
	"proofgate/internal/imagepin"
	"proofgate/internal/sandbox"
)

const builtTestImageID = "sha256:abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"

type fakeImages struct {
	mu    sync.Mutex
	calls []imagebuild.Plan
	fn    func(plan imagebuild.Plan) (imagebuild.Result, error)
}

func (f *fakeImages) Resolve(_ context.Context, plan imagebuild.Plan) (imagebuild.Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, plan)
	f.mu.Unlock()
	if f.fn != nil {
		return f.fn(plan)
	}
	if plan.Image.Pinned != "" {
		return imagebuild.Result{ImageRef: plan.Image, Digest: plan.Image.Digest}, nil
	}
	return imagebuild.Result{}, errors.New("fake resolver has no build result")
}

func (f *fakeImages) results() []imagebuild.Plan {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]imagebuild.Plan(nil), f.calls...)
}

func builtResult(t *testing.T) imagebuild.Result {
	t.Helper()
	ref, err := imagepin.Parse(builtTestImageID)
	if err != nil {
		t.Fatal(err)
	}
	return imagebuild.Result{
		ImageRef: ref,
		Digest:   ref.Digest,
		Built:    true,
		Log:      []byte("built image\napi_token=ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"),
	}
}

func TestVerifyDockerfileBuildRecordsImageDigestAndLog(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{
		base:    base,
		runsSet: true,
		runs:    2,
	})
	buildDir := t.TempDir()
	dockerfile := filepath.Join(buildDir, "Dockerfile")
	if err := os.WriteFile(dockerfile, []byte("FROM scratch\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(t.TempDir(), "bundle")
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		return fakeResult(1, "signal"), nil
	})
	images := &fakeImages{fn: func(plan imagebuild.Plan) (imagebuild.Result, error) {
		if !plan.IsBuild() || plan.Kind != imagebuild.KindDockerfile {
			t.Errorf("unexpected image plan: %+v", plan)
		}
		return builtResult(t), nil
	}}
	code, stdout, stderr := runCLI(t, Deps{Runner: runner, Images: images}, "verify",
		"--report", report, "--repo", repo, "--dockerfile", dockerfile, "--out", outDir)
	if code != ExitOK {
		t.Fatalf("code=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	plans := images.results()
	if len(plans) != 1 || plans[0].ContextDir != buildDir || plans[0].Dockerfile != dockerfile || plans[0].AllowBuildNetwork {
		t.Fatalf("plans = %+v", plans)
	}
	if len(runner.calls) != 2 {
		t.Fatalf("runner calls = %d, want 2", len(runner.calls))
	}
	for _, spec := range runner.calls {
		if spec.ImageRef != builtTestImageID {
			t.Errorf("runner image = %q, want built ID", spec.ImageRef)
		}
	}
	b := readBundle(t, outDir)
	if b.Subject.BaseImageDigest != builtTestImageID {
		t.Fatalf("subject digest = %q", b.Subject.BaseImageDigest)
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
	foundArtifact := false
	for _, artifact := range b.Artifacts {
		if artifact.Path == "logs/build.log" {
			foundArtifact = true
			if !artifact.Redacted || !strings.Contains(artifact.Description, "Output of sandbox image build") {
				t.Errorf("build artifact = %+v", artifact)
			}
		}
	}
	if !foundArtifact {
		t.Fatalf("logs/build.log artifact missing: %+v", b.Artifacts)
	}
	logData, err := os.ReadFile(filepath.Join(outDir, "logs", "build.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(logData), "ghp_aaaaaaaa") || !strings.Contains(string(logData), "[REDACTED]") {
		t.Fatalf("build log was not redacted: %q", logData)
	}
}

func TestVerifyComposeAndDevcontainerBuildSources(t *testing.T) {
	cases := []struct {
		name string
		args func(t *testing.T) []string
		want imagebuild.Kind
	}{
		{
			name: "compose",
			args: func(t *testing.T) []string {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM scratch\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				compose := filepath.Join(dir, "compose.yml")
				if err := os.WriteFile(compose, []byte("services:\n  sandbox:\n    build:\n      context: .\n      dockerfile: Dockerfile\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				return []string{"--compose-file", compose, "--compose-service", "sandbox"}
			},
			want: imagebuild.KindCompose,
		},
		{
			name: "devcontainer",
			args: func(t *testing.T) []string {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM scratch\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				dev := filepath.Join(dir, "devcontainer.json")
				if err := os.WriteFile(dev, []byte(`{"build": {"dockerfile": "Dockerfile", "context": "."}}`), 0o644); err != nil {
					t.Fatal(err)
				}
				return []string{"--devcontainer", dev}
			},
			want: imagebuild.KindDevcontainer,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chdirTemp(t)
			repo, base, _ := newTestRepo(t)
			// A report-level image is overridden by the operator's build source.
			report := writeTestReport(t, t.TempDir(), reportOptions{
				base:    base,
				image:   testImageDigest,
				runsSet: true,
				runs:    1,
			})
			outDir := filepath.Join(t.TempDir(), "bundle")
			runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
				return fakeResult(1, "signal"), nil
			})
			images := &fakeImages{fn: func(plan imagebuild.Plan) (imagebuild.Result, error) {
				if plan.Kind != tc.want {
					t.Errorf("plan kind = %q, want %q", plan.Kind, tc.want)
				}
				return builtResult(t), nil
			}}
			args := append([]string{"verify", "--report", report, "--repo", repo, "--out", outDir}, tc.args(t)...)
			code, stdout, stderr := runCLI(t, Deps{Runner: runner, Images: images}, args...)
			if code != ExitOK {
				t.Fatalf("code=%d stderr=%s stdout=%s", code, stderr, stdout)
			}
			if len(runner.calls) != 1 || runner.calls[0].ImageRef != builtTestImageID {
				t.Fatalf("runner calls = %+v", runner.calls)
			}
			b := readBundle(t, outDir)
			if b.Subject.BaseImageDigest != builtTestImageID {
				t.Fatalf("digest = %q", b.Subject.BaseImageDigest)
			}
		})
	}
}

func TestVerifyExplicitPullAndAllowBuildNetwork(t *testing.T) {
	t.Run("explicit pull", func(t *testing.T) {
		chdirTemp(t)
		repo, base, _ := newTestRepo(t)
		repoRef := "ghcr.io/example/demo@" + testImageDigest
		report := writeTestReport(t, t.TempDir(), reportOptions{
			base:    base,
			image:   repoRef,
			runsSet: true,
			runs:    1,
		})
		outDir := filepath.Join(t.TempDir(), "bundle")
		runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
			return fakeResult(1, "signal"), nil
		})
		images := &fakeImages{fn: func(plan imagebuild.Plan) (imagebuild.Result, error) {
			if plan.Kind != imagebuild.KindPull || !plan.Pull || plan.Image.Pinned != repoRef {
				t.Errorf("plan = %+v", plan)
			}
			return imagebuild.Result{
				ImageRef: plan.Image,
				Digest:   plan.Image.Digest,
				Pulled:   true,
				Log:      []byte("pull output\n"),
			}, nil
		}}
		code, stdout, stderr := runCLI(t, Deps{Runner: runner, Images: images}, "verify",
			"--report", report, "--repo", repo, "--image", repoRef, "--pull", "--out", outDir)
		if code != ExitOK {
			t.Fatalf("code=%d stderr=%s stdout=%s", code, stderr, stdout)
		}
		if len(runner.calls) != 1 || runner.calls[0].ImageRef != repoRef {
			t.Fatalf("runner calls = %+v", runner.calls)
		}
		b := readBundle(t, outDir)
		if b.Subject.BaseImageDigest != testImageDigest {
			t.Fatalf("digest = %q", b.Subject.BaseImageDigest)
		}
		foundPullLimit := false
		foundBuildArtifact := false
		for _, lim := range b.Limitations {
			if strings.Contains(lim, "explicit operator-requested pull") {
				foundPullLimit = true
			}
		}
		for _, artifact := range b.Artifacts {
			if artifact.Path == "logs/build.log" {
				foundBuildArtifact = true
			}
		}
		if !foundPullLimit || !foundBuildArtifact {
			t.Fatalf("pull limitation/artifact missing: limits=%v artifacts=%+v", b.Limitations, b.Artifacts)
		}
	})

	t.Run("allow build network", func(t *testing.T) {
		chdirTemp(t)
		repo, base, _ := newTestRepo(t)
		report := writeTestReport(t, t.TempDir(), reportOptions{base: base, runsSet: true, runs: 1})
		dir := t.TempDir()
		dockerfile := filepath.Join(dir, "Dockerfile")
		if err := os.WriteFile(dockerfile, []byte("FROM scratch\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
			return fakeResult(1, "signal"), nil
		})
		images := &fakeImages{fn: func(plan imagebuild.Plan) (imagebuild.Result, error) {
			if !plan.AllowBuildNetwork {
				t.Errorf("AllowBuildNetwork = false, want true")
			}
			return builtResult(t), nil
		}}
		code, stdout, stderr := runCLI(t, Deps{Runner: runner, Images: images}, "verify",
			"--report", report, "--repo", repo, "--dockerfile", dockerfile,
			"--allow-build-network", "--out", filepath.Join(t.TempDir(), "bundle"))
		if code != ExitOK {
			t.Fatalf("code=%d stderr=%s stdout=%s", code, stderr, stdout)
		}
	})
}

func TestVerifyImageBuildFailureIsOperationalAndWritesNoBundle(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, runsSet: true, runs: 1})
	dir := t.TempDir()
	dockerfile := filepath.Join(dir, "Dockerfile")
	if err := os.WriteFile(dockerfile, []byte("FROM scratch\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(t.TempDir(), "bundle")
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		return fakeResult(1, "signal"), nil
	})
	images := &fakeImages{fn: func(plan imagebuild.Plan) (imagebuild.Result, error) {
		return imagebuild.Result{Built: true, Log: []byte("build output\n")}, errors.New("image build failed (exit 1): RUN failed")
	}}
	code, stdout, stderr := runCLI(t, Deps{Runner: runner, Images: images}, "verify",
		"--report", report, "--repo", repo, "--dockerfile", dockerfile, "--out", outDir)
	if code != ExitError {
		t.Fatalf("code=%d, want %d; stdout=%s stderr=%s", code, ExitError, stdout, stderr)
	}
	if !strings.Contains(stderr, "sandbox image preparation failed") || !strings.Contains(stderr, "RUN failed") {
		t.Fatalf("stderr = %q", stderr)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("runner calls = %d, want 0", len(runner.calls))
	}
	if _, err := os.Stat(filepath.Join(outDir, "bundle.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("bundle should not be written on build failure (stat err=%v)", err)
	}
}

func TestVerifyImageSourceValidation(t *testing.T) {
	t.Run("invalid devcontainer is needs_information before Docker", func(t *testing.T) {
		chdirTemp(t)
		repo, base, _ := newTestRepo(t)
		report := writeTestReport(t, t.TempDir(), reportOptions{base: base})
		dir := t.TempDir()
		dev := filepath.Join(dir, "devcontainer.json")
		if err := os.WriteFile(dev, []byte(`{"image": "demo:latest"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		runner := newFakeRunner(nil)
		runner.checkErr = errors.New("docker should not be called")
		images := &fakeImages{}
		code, _, stderr := runCLI(t, Deps{Runner: runner, Images: images}, "verify",
			"--report", report, "--repo", repo, "--devcontainer", dev)
		if code != ExitNeedsInformation || !strings.Contains(stderr, "needs_information") {
			t.Fatalf("code=%d stderr=%q", code, stderr)
		}
		if len(images.results()) != 0 {
			t.Fatalf("resolver called for invalid source: %+v", images.results())
		}
	})
	t.Run("missing Dockerfile is I/O error", func(t *testing.T) {
		chdirTemp(t)
		repo, base, _ := newTestRepo(t)
		report := writeTestReport(t, t.TempDir(), reportOptions{base: base})
		images := &fakeImages{}
		code, _, stderr := runCLI(t, Deps{Runner: newFakeRunner(nil), Images: images}, "verify",
			"--report", report, "--repo", repo, "--dockerfile", filepath.Join(t.TempDir(), "missing"))
		if code != ExitError || !strings.Contains(stderr, "prepare sandbox image source") {
			t.Fatalf("code=%d stderr=%q", code, stderr)
		}
		if len(images.results()) != 0 {
			t.Fatalf("resolver called for missing Dockerfile: %+v", images.results())
		}
	})
	t.Run("no source mentions build options", func(t *testing.T) {
		chdirTemp(t)
		repo, base, _ := newTestRepo(t)
		report := writeTestReport(t, t.TempDir(), reportOptions{base: base})
		code, _, stderr := runCLI(t, Deps{Runner: newFakeRunner(nil)}, "verify", "--use-report-image", "--report", report, "--repo", repo)
		if code != ExitNeedsInformation || !strings.Contains(stderr, "--dockerfile") {
			t.Fatalf("code=%d stderr=%q", code, stderr)
		}
	})
}

func TestVerifyImageFlagCombinations(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest})
	dir := t.TempDir()
	dockerfile := filepath.Join(dir, "Dockerfile")
	if err := os.WriteFile(dockerfile, []byte("FROM scratch\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := [][]string{
		{"verify", "--report", report, "--repo", repo, "--image", testImageDigest, "--dockerfile", dockerfile},
		{"verify", "--report", report, "--repo", repo, "--pull", "--dockerfile", dockerfile},
		{"verify", "--report", report, "--repo", repo, "--build-context", dir},
		{"verify", "--report", report, "--repo", repo, "--compose-service", "app"},
		{"verify", "--report", report, "--repo", repo, "--dockerfile", dockerfile, "--compose-file", "x"},
		{"verify", "--report", report, "--repo", repo, "--allow-build-network"},
	}
	for _, args := range cases {
		code, _, stderr := runCLI(t, Deps{Runner: newFakeRunner(nil)}, args...)
		if code != ExitError {
			t.Errorf("%v: code=%d, want %d (stderr=%q)", args, code, ExitError, stderr)
		}
	}
}

func TestVerifyBuildResultMissingDigestIsOperationalError(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base})
	dir := t.TempDir()
	dockerfile := filepath.Join(dir, "Dockerfile")
	if err := os.WriteFile(dockerfile, []byte("FROM scratch\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runner := newFakeRunner(nil)
	images := &fakeImages{fn: func(plan imagebuild.Plan) (imagebuild.Result, error) {
		return imagebuild.Result{Built: true}, nil
	}}
	code, _, stderr := runCLI(t, Deps{Runner: runner, Images: images}, "verify",
		"--report", report, "--repo", repo, "--dockerfile", dockerfile)
	if code != ExitError || !strings.Contains(stderr, "incomplete image reference") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("runner calls = %d, want 0", len(runner.calls))
	}
}
