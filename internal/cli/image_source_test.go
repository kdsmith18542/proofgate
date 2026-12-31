package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"proofgate/internal/imagebuild"
	"proofgate/internal/sandbox"
)

const reportImageLimitation = "chosen by the untrusted report"

func hasLimitation(lims []string, substr string) bool {
	for _, lim := range lims {
		if strings.Contains(lim, substr) {
			return true
		}
	}
	return false
}

// The report is untrusted input, so the image it names must not pick the
// sandbox image unless the operator opts in.
func TestVerifyIgnoresReportImageByDefault(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest})
	runner := newFakeRunner(nil)
	images := &fakeImages{}
	outDir := filepath.Join(t.TempDir(), "bundle")
	code, _, stderr := runCLI(t, Deps{Runner: runner, Images: images}, "verify",
		"--report", report, "--repo", repo, "--out", outDir)
	if code != ExitNeedsInformation {
		t.Fatalf("code=%d, want %d (stderr=%q)", code, ExitNeedsInformation, stderr)
	}
	for _, want := range []string{"subject.base_image", "untrusted", "--image", "--use-report-image"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing %q: %q", want, stderr)
		}
	}
	if len(runner.calls) != 0 || len(images.results()) != 0 {
		t.Fatalf("sandbox touched: runs=%d resolves=%d", len(runner.calls), len(images.results()))
	}
}

func TestVerifyOperatorImageOverridesReportWithoutLimitation(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest, runsSet: true, runs: 1})
	operatorImage := "registry.example/operator@" + builtTestImageID
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		return fakeResult(1, "signal"), nil
	})
	outDir := filepath.Join(t.TempDir(), "bundle")
	code, stdout, stderr := runCLI(t, Deps{Runner: runner, Images: &fakeImages{}}, "verify",
		"--report", report, "--repo", repo, "--image", operatorImage, "--out", outDir)
	if code != ExitOK {
		t.Fatalf("code=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	if len(runner.calls) != 1 || runner.calls[0].ImageRef != operatorImage {
		t.Fatalf("runner specs = %+v", runner.calls)
	}
	b := readBundle(t, outDir)
	if hasLimitation(b.Limitations, reportImageLimitation) {
		t.Fatalf("unexpected report-image limitation: %v", b.Limitations)
	}
}

func TestVerifyUseReportImageRecordsLimitation(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest, runsSet: true, runs: 1})
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		return fakeResult(1, "signal"), nil
	})
	images := &fakeImages{}
	outDir := filepath.Join(t.TempDir(), "bundle")
	code, stdout, stderr := runCLI(t, Deps{Runner: runner, Images: images}, "verify",
		"--use-report-image", "--report", report, "--repo", repo, "--out", outDir)
	if code != ExitOK {
		t.Fatalf("code=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	for _, plan := range images.results() {
		if plan.Pull || plan.Kind == imagebuild.KindPull {
			t.Fatalf("report image must never be pulled: %+v", plan)
		}
	}
	b := readBundle(t, outDir)
	if !hasLimitation(b.Limitations, reportImageLimitation) {
		t.Fatalf("report-image limitation missing: %v", b.Limitations)
	}
}

func TestVerifyUseReportImageWithoutBaseImage(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base})
	code, _, stderr := runCLI(t, Deps{Runner: newFakeRunner(nil)}, "verify",
		"--use-report-image", "--report", report, "--repo", repo)
	if code != ExitNeedsInformation || !strings.Contains(stderr, "--use-report-image") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestVerifyReportImageFlagCombinations(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest})
	dockerfile := filepath.Join(t.TempDir(), "Dockerfile")
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"verify", "--report", report, "--repo", repo, "--pull"}, "--pull requires --image"},
		{[]string{"verify", "--report", report, "--repo", repo, "--pull", "--use-report-image"}, "never pulled"},
		{[]string{"verify", "--report", report, "--repo", repo, "--use-report-image", "--image", testImageDigest}, "cannot be combined"},
		{[]string{"verify", "--report", report, "--repo", repo, "--use-report-image", "--dockerfile", dockerfile}, "cannot be combined"},
	}
	for _, tc := range cases {
		runner := newFakeRunner(nil)
		images := &fakeImages{}
		code, _, stderr := runCLI(t, Deps{Runner: runner, Images: images}, tc.args...)
		if code != ExitError || !strings.Contains(stderr, tc.want) {
			t.Errorf("%v: code=%d stderr=%q, want exit %d containing %q", tc.args, code, stderr, ExitError, tc.want)
		}
		if len(runner.calls) != 0 || len(images.results()) != 0 {
			t.Errorf("%v: sandbox touched", tc.args)
		}
	}
}
