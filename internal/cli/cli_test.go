package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proofgate/internal/evidence"
	"proofgate/internal/model"
	"proofgate/internal/sandbox"
)

const testImageDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type fakeRunner struct {
	info             sandbox.Info
	checkErr         error
	checkRuntimeErr  error
	checkedRuntimes  []string
	checkRootlessErr error
	rootlessChecks   int
	calls            []sandbox.Spec
	run              func(call int, spec sandbox.Spec) (sandbox.Result, error)
}

func (f *fakeRunner) Check(context.Context) (sandbox.Info, error) {
	if f.checkErr != nil {
		return sandbox.Info{}, f.checkErr
	}
	return f.info, nil
}

func (f *fakeRunner) CheckRuntime(_ context.Context, runtimeName string) error {
	f.checkedRuntimes = append(f.checkedRuntimes, runtimeName)
	if f.checkRuntimeErr != nil {
		return f.checkRuntimeErr
	}
	return nil
}

func (f *fakeRunner) CheckRootless(context.Context) error {
	f.rootlessChecks++
	if f.checkRootlessErr != nil {
		return f.checkRootlessErr
	}
	return nil
}

func (f *fakeRunner) Run(_ context.Context, spec sandbox.Spec) (sandbox.Result, error) {
	f.calls = append(f.calls, spec)
	if f.run == nil {
		return fakeResult(1, "vulnerable output"), nil
	}
	return f.run(len(f.calls), spec)
}

func fakeResult(exitCode int, log string) sandbox.Result {
	return sandbox.Result{
		ExitCode:   exitCode,
		DurationMS: 12,
		Log:        []byte(log),
		StartedAt:  time.Date(2026, 12, 16, 1, 2, 3, 0, time.UTC),
	}
}

func newFakeRunner(fn func(call int, spec sandbox.Spec) (sandbox.Result, error)) *fakeRunner {
	return &fakeRunner{
		info: sandbox.Info{Version: "27.0.0-test", OS: "linux", Arch: "amd64"},
		run:  fn,
	}
}

func chdirTemp(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	return dir
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// newTestRepo creates a two-commit git repository and returns the directory,
// the base commit and the patched commit.
func newTestRepo(t *testing.T) (dir, base, head string) {
	t.Helper()
	dir = t.TempDir()
	git(t, dir, "init", "-b", "main")
	git(t, dir, "config", "user.name", "ProofGate Test")
	git(t, dir, "config", "user.email", "proofgate-test@example.invalid")
	git(t, dir, "config", "commit.gpgsign", "false")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("base revision\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-m", "base")
	base = git(t, dir, "rev-parse", "HEAD")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("patched revision\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-m", "patch")
	head = git(t, dir, "rev-parse", "HEAD")
	return dir, base, head
}

type reportOptions struct {
	base       string
	head       string
	image      string
	runs       int
	runsSet    bool
	summary    string
	recipeType string
	command    []string
	noRecipe   bool
}

func writeTestReport(t *testing.T, dir string, opts reportOptions) string {
	t.Helper()
	subject := map[string]any{
		"repo":        "github.com/example/proofgate-test",
		"base_commit": opts.base,
	}
	if opts.head != "" {
		subject["head_commit"] = opts.head
	}
	if opts.image != "" {
		subject["base_image"] = opts.image
	}
	recipeType := opts.recipeType
	if recipeType == "" {
		recipeType = "shell"
	}
	command := opts.command
	if len(command) == 0 {
		command = []string{"sh", "repro/run.sh"}
	}
	recipe := map[string]any{
		"type":    recipeType,
		"command": command,
	}
	if opts.runsSet {
		recipe["runs_per_phase"] = opts.runs
	}
	summary := opts.summary
	if summary == "" {
		summary = "The demo endpoint panics when the input is malformed."
	}
	doc := map[string]any{
		"report_version": 1,
		"claim": map[string]any{
			"summary":    summary,
			"source":     "manual",
			"report_url": "https://example.invalid/reports/pg-0001",
		},
		"subject": subject,
	}
	if !opts.noRecipe {
		doc["recipe"] = recipe
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "report.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func runCLI(t *testing.T, deps Deps, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = Run(context.Background(), args, &out, &errOut, deps)
	return code, out.String(), errOut.String()
}

func readBundle(t *testing.T, dir string) model.Bundle {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := evidence.VerifyBundleJSON(data, nil)
	if err != nil {
		t.Fatalf("bundle did not verify: %v", err)
	}
	return *bundle
}

func TestVersionAndHelp(t *testing.T) {
	code, stdout, _ := runCLI(t, Deps{}, "version")
	if code != ExitOK || !strings.Contains(stdout, "proofgate ") {
		t.Fatalf("version: code=%d out=%q", code, stdout)
	}
	for _, args := range [][]string{
		{"help"},
		{"verify", "--help"},
		{"patch-check", "--help"},
		{"help", "verify"},
		{"bundle", "verify", "--help"},
		{"keygen", "--help"},
	} {
		code, stdout, stderr := runCLI(t, Deps{}, args...)
		if code != ExitOK || !strings.Contains(stdout, "Usage:") {
			t.Errorf("%v: code=%d stdout=%q stderr=%q", args, code, stdout, stderr)
		}
	}
	code, stdout, _ = runCLI(t, Deps{}, "verify", "--help")
	for _, want := range []string{"--report", "--repo", "--image", "--pull", "--dockerfile", "--build-context", "--compose-file", "--compose-service", "--devcontainer", "--allow-build-network", "--assist", "--assist-policy", "--assist-endpoint", "--assist-model", "--assist-key-file", "--assist-log", "--isolation", "--container-runtime", "--runs", "--config", "--sign-key"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("verify --help missing %q", want)
		}
	}
}

func TestVerifyHelpMentionsExitCodes(t *testing.T) {
	_, stdout, _ := runCLI(t, Deps{}, "help", "verify")
	for _, want := range []string{"reproduced", "not_reproduced", "needs_information", "inconclusive", "Exit codes"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("help missing %q", want)
		}
	}
}

func TestVerifyReproducedWritesVerifiableBundle(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest, runsSet: true, runs: 3})
	outDir := filepath.Join(t.TempDir(), "bundle")
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		return fakeResult(1, "panic: runtime error: index out of range\n"), nil
	})

	code, stdout, stderr := runCLI(t, Deps{Runner: runner}, "verify", "--use-report-image", "--report", report, "--repo", repo, "--out", outDir)
	if code != ExitOK {
		t.Fatalf("code=%d, want 0\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "reproduced") || !strings.Contains(stdout, "Bundle:") {
		t.Fatalf("stdout missing verdict/path:\n%s", stdout)
	}
	if len(runner.calls) != 3 {
		t.Fatalf("runner calls = %d, want 3", len(runner.calls))
	}
	for _, spec := range runner.calls {
		if spec.ImageRef != testImageDigest {
			t.Errorf("image ref = %q", spec.ImageRef)
		}
		if spec.Command[0] != "sh" {
			t.Errorf("command = %v", spec.Command)
		}
		if spec.WorkingDir != "/workspace" {
			t.Errorf("working dir = %q", spec.WorkingDir)
		}
		if _, err := os.Stat(spec.SnapshotDir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("snapshot %s still exists after verify (err=%v)", spec.SnapshotDir, err)
		}
	}
	b := readBundle(t, outDir)
	if b.Verdict != model.VerdictReproduced || b.PatchCheck != nil {
		t.Fatalf("unexpected verdict/patch_check: %s %+v", b.Verdict, b.PatchCheck)
	}
	if b.Subject.BaseCommit != base || b.Subject.BaseImageDigest != testImageDigest {
		t.Fatalf("subject = %+v", b.Subject)
	}
	if b.Subject.HeadCommit != "" {
		t.Fatalf("head commit should be empty, got %q", b.Subject.HeadCommit)
	}
	if len(b.Runs) != 3 || len(b.Artifacts) != 3 {
		t.Fatalf("runs=%d artifacts=%d", len(b.Runs), len(b.Artifacts))
	}
	for i, run := range b.Runs {
		if run.Outcome != model.OutcomeVulnerableSignal || run.ExitCode != 1 || run.LogSHA256 == "" || run.LogExcerpt == "" {
			t.Errorf("run %d = %+v", i, run)
		}
	}
	if b.Environment.Runner != "docker/27.0.0-test" || b.Environment.Isolation != "docker" || b.Environment.Network != "disabled" || b.Environment.OS != "linux" || b.Environment.Arch != "amd64" {
		t.Fatalf("environment = %+v", b.Environment)
	}
	if b.Environment.Limits == nil || b.Environment.Limits.TimeoutSeconds != 120 || b.Environment.Limits.MemoryMB != 512 || b.Environment.Limits.CPUMillis != 1000 {
		t.Fatalf("limits = %+v", b.Environment.Limits)
	}
	reportBytes, _ := os.ReadFile(report)
	sum := sha256.Sum256(reportBytes)
	if b.Claim.ReportSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("report sha = %s", b.Claim.ReportSHA256)
	}
	for _, artifact := range b.Artifacts {
		data, err := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(artifact.Path)))
		if err != nil {
			t.Errorf("artifact %s: %v", artifact.Path, err)
			continue
		}
		artifactSum := sha256.Sum256(data)
		if hex.EncodeToString(artifactSum[:]) != artifact.SHA256 || int64(len(data)) != artifact.SizeBytes {
			t.Errorf("artifact %s hash/size mismatch", artifact.Path)
		}
	}
	if _, err := os.Stat(filepath.Join(outDir, "bundle.md")); err != nil {
		t.Errorf("bundle.md missing: %v", err)
	}
	if len(b.Limitations) < 3 {
		t.Errorf("limitations unexpectedly short: %v", b.Limitations)
	}
}

func TestVerifyConfigAndRunsFlag(t *testing.T) {
	cwd := chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest, runsSet: true, runs: 3})
	cfgPath := filepath.Join(cwd, "proofgate.yml")
	if err := os.WriteFile(cfgPath, []byte("timeout_seconds: 7\nmemory_mb: 256\ncpu_millis: 500\npids_limit: 33\ntmpfs_mb: 16\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		return fakeResult(1, "signal"), nil
	})
	code, stdout, stderr := runCLI(t, Deps{Runner: runner}, "verify", "--use-report-image", "--report", report, "--repo", repo, "--out", filepath.Join(t.TempDir(), "out"), "--runs", "2")
	if code != ExitOK {
		t.Fatalf("code=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	if len(runner.calls) != 2 {
		t.Fatalf("calls=%d, want 2 (from --runs)", len(runner.calls))
	}
	spec := runner.calls[0]
	if spec.Limits.TimeoutSeconds != 7 || spec.Limits.MemoryMB != 256 || spec.Limits.CPUMillis != 500 || spec.PidsLimit != 33 || spec.TmpfsMB != 16 {
		t.Fatalf("config not applied to runner spec: %+v", spec)
	}
}

func TestConfigDefaultRunsAppliedWhenRecipeOmitsIt(t *testing.T) {
	cwd := chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest})
	if err := os.WriteFile(filepath.Join(cwd, "proofgate.yml"), []byte("runs_per_phase: 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		return fakeResult(1, "signal"), nil
	})
	code, _, stderr := runCLI(t, Deps{Runner: runner}, "verify", "--use-report-image", "--report", report, "--repo", repo, "--out", filepath.Join(t.TempDir(), "out"))
	if code != ExitOK {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	if len(runner.calls) != 2 {
		t.Fatalf("calls=%d, want 2 from config default", len(runner.calls))
	}
}

func TestVerifyPatchCheckPasses(t *testing.T) {
	chdirTemp(t)
	repo, base, head := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, head: head, image: testImageDigest})
	outDir := filepath.Join(t.TempDir(), "bundle")
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		if call <= 3 {
			return fakeResult(1, "panic"), nil
		}
		return fakeResult(0, "ok"), nil
	})
	code, stdout, stderr := runCLI(t, Deps{Runner: runner}, "patch-check", "--use-report-image", "--report", report, "--repo", repo, "--out", outDir)
	if code != ExitOK {
		t.Fatalf("code=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	b := readBundle(t, outDir)
	if b.Verdict != model.VerdictReproduced || b.PatchCheck == nil || !b.PatchCheck.Evaluated || !b.PatchCheck.Passed {
		t.Fatalf("verdict=%s patch=%+v", b.Verdict, b.PatchCheck)
	}
	if b.PatchCheck.BaseCommit != base || b.PatchCheck.HeadCommit != head || b.Subject.HeadCommit != head {
		t.Fatalf("commit records wrong: subject=%+v patch=%+v", b.Subject, b.PatchCheck)
	}
	if len(b.Runs) != 6 {
		t.Fatalf("runs=%d, want 6", len(b.Runs))
	}
	for _, run := range b.Runs[3:] {
		if run.Phase != model.PhaseAfter || run.Outcome != model.OutcomeNoVulnerableSignal {
			t.Errorf("after run = %+v", run)
		}
	}
}

func TestVerifyPatchStillVulnerableDoesNotPass(t *testing.T) {
	chdirTemp(t)
	repo, base, head := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, head: head, image: testImageDigest})
	outDir := filepath.Join(t.TempDir(), "bundle")
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		return fakeResult(1, "panic"), nil
	})
	code, stdout, stderr := runCLI(t, Deps{Runner: runner}, "verify", "--use-report-image", "--report", report, "--repo", repo, "--out", outDir)
	if code != ExitOK {
		t.Fatalf("code=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	b := readBundle(t, outDir)
	if b.Verdict != model.VerdictReproduced || b.PatchCheck == nil || !b.PatchCheck.Evaluated || b.PatchCheck.Passed {
		t.Fatalf("verdict=%s patch=%+v", b.Verdict, b.PatchCheck)
	}
	if b.PatchCheck.Note == "" {
		t.Fatal("patch failure should carry a note")
	}
}

func TestVerifyNotReproducedAndPatchNotPassed(t *testing.T) {
	chdirTemp(t)
	repo, base, head := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, head: head, image: testImageDigest})
	outDir := filepath.Join(t.TempDir(), "bundle")
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		return fakeResult(0, "all good"), nil
	})
	code, stdout, stderr := runCLI(t, Deps{Runner: runner}, "verify", "--use-report-image", "--report", report, "--repo", repo, "--out", outDir)
	if code != ExitNotReproduced {
		t.Fatalf("code=%d, want %d\nstderr=%s stdout=%s", code, ExitNotReproduced, stderr, stdout)
	}
	b := readBundle(t, outDir)
	if b.Verdict != model.VerdictNotReproduced || b.PatchCheck == nil || !b.PatchCheck.Evaluated || b.PatchCheck.Passed {
		t.Fatalf("verdict=%s patch=%+v", b.Verdict, b.PatchCheck)
	}
	for _, lim := range b.Limitations {
		if strings.Contains(strings.ToLower(lim), "not mean") || strings.Contains(strings.ToLower(lim), "does not mean") {
			return
		}
	}
	t.Errorf("not_reproduced limitations should explicitly disclaim 'false': %v", b.Limitations)
}

func TestVerifyInconclusiveOnTimeout(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest})
	outDir := filepath.Join(t.TempDir(), "bundle")
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		r := fakeResult(-1, "hung")
		r.TimedOut = true
		return r, nil
	})
	code, stdout, stderr := runCLI(t, Deps{Runner: runner}, "verify", "--use-report-image", "--report", report, "--repo", repo, "--out", outDir)
	if code != ExitInconclusive {
		t.Fatalf("code=%d, want %d\nstderr=%s stdout=%s", code, ExitInconclusive, stderr, stdout)
	}
	b := readBundle(t, outDir)
	if b.Verdict != model.VerdictInconclusive {
		t.Fatalf("verdict=%s", b.Verdict)
	}
	for _, run := range b.Runs {
		if run.Outcome != model.OutcomeTimeout {
			t.Errorf("run outcome = %s, want timeout", run.Outcome)
		}
	}
}

func TestVerifyRunnerErrorIsRecordedNotSkipped(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest})
	outDir := filepath.Join(t.TempDir(), "bundle")
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		return sandbox.Result{}, errors.New("docker daemon disappeared")
	})
	code, stdout, stderr := runCLI(t, Deps{Runner: runner}, "verify", "--use-report-image", "--report", report, "--repo", repo, "--out", outDir)
	if code != ExitInconclusive {
		t.Fatalf("code=%d, want %d\nstderr=%s stdout=%s", code, ExitInconclusive, stderr, stdout)
	}
	if len(runner.calls) != 3 {
		t.Fatalf("runner calls=%d, want 3 (must not silently skip)", len(runner.calls))
	}
	b := readBundle(t, outDir)
	for _, run := range b.Runs {
		if run.Outcome != model.OutcomeError || run.ExitCode != -1 {
			t.Errorf("run = %+v", run)
		}
	}
}

func TestVerifyNeedsInformation(t *testing.T) {
	t.Run("no image", func(t *testing.T) {
		chdirTemp(t)
		repo, base, _ := newTestRepo(t)
		report := writeTestReport(t, t.TempDir(), reportOptions{base: base})
		code, _, stderr := runCLI(t, Deps{Runner: newFakeRunner(nil)}, "verify", "--use-report-image", "--report", report, "--repo", repo)
		if code != ExitNeedsInformation || !strings.Contains(stderr, "needs_information") {
			t.Fatalf("code=%d stderr=%q", code, stderr)
		}
	})
	t.Run("malformed report", func(t *testing.T) {
		chdirTemp(t)
		bad := filepath.Join(t.TempDir(), "bad.json")
		if err := os.WriteFile(bad, []byte("{not json"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := runCLI(t, Deps{Runner: newFakeRunner(nil)}, "verify", "--use-report-image", "--report", bad)
		if code != ExitNeedsInformation || !strings.Contains(stderr, "needs_information") {
			t.Fatalf("code=%d stderr=%q", code, stderr)
		}
	})
	t.Run("patch-check without patch", func(t *testing.T) {
		chdirTemp(t)
		repo, base, _ := newTestRepo(t)
		report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest})
		code, _, stderr := runCLI(t, Deps{Runner: newFakeRunner(nil)}, "patch-check", "--use-report-image", "--report", report, "--repo", repo)
		if code != ExitNeedsInformation || !strings.Contains(stderr, "head_commit") {
			t.Fatalf("code=%d stderr=%q", code, stderr)
		}
	})
	t.Run("unknown commit", func(t *testing.T) {
		chdirTemp(t)
		repo, _, _ := newTestRepo(t)
		report := writeTestReport(t, t.TempDir(), reportOptions{base: "deadbeefdeadbeef", image: testImageDigest})
		code, _, stderr := runCLI(t, Deps{Runner: newFakeRunner(nil)}, "verify", "--use-report-image", "--report", report, "--repo", repo)
		if code != ExitNeedsInformation || !strings.Contains(stderr, "not found") {
			t.Fatalf("code=%d stderr=%q", code, stderr)
		}
	})
	t.Run("missing report file", func(t *testing.T) {
		chdirTemp(t)
		code, _, _ := runCLI(t, Deps{}, "verify", "--use-report-image", "--report", filepath.Join(t.TempDir(), "missing.json"))
		if code != ExitError {
			t.Fatalf("code=%d, want %d", code, ExitError)
		}
	})
}

func TestVerifyDockerUnavailable(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest})
	runner := newFakeRunner(nil)
	runner.checkErr = errors.New("Cannot connect to the Docker daemon")
	code, stdout, stderr := runCLI(t, Deps{Runner: runner}, "verify", "--use-report-image", "--report", report, "--repo", repo, "--out", filepath.Join(t.TempDir(), "out"))
	if code != ExitError {
		t.Fatalf("code=%d, want 1; stderr=%s stdout=%s", code, stderr, stdout)
	}
	if !strings.Contains(stderr, "Docker") || len(runner.calls) != 0 {
		t.Fatalf("stderr=%q calls=%d", stderr, len(runner.calls))
	}
}

func TestKeygenSignAndBundleVerify(t *testing.T) {
	cwd := chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest})
	keysDir := filepath.Join(cwd, "keys")
	code, stdout, stderr := runCLI(t, Deps{}, "keygen", "--out", keysDir)
	if code != ExitOK || !strings.Contains(stdout, "key id:") {
		t.Fatalf("keygen: code=%d out=%q err=%q", code, stdout, stderr)
	}
	privatePath := filepath.Join(keysDir, "ed25519-private.pem")
	publicPath := filepath.Join(keysDir, "ed25519-public.pem")
	if info, err := os.Stat(privatePath); err != nil || info.IsDir() {
		t.Fatalf("private key missing: %v", err)
	}
	// A second keygen into the same directory must refuse to overwrite keys.
	if code, _, _ := runCLI(t, Deps{}, "keygen", "--out", keysDir); code != ExitError {
		t.Fatalf("keygen overwrite code=%d, want 1", code)
	}

	outDir := filepath.Join(t.TempDir(), "signed-bundle")
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		return fakeResult(1, "api_token=ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"), nil
	})
	code, stdout, stderr = runCLI(t, Deps{Runner: runner}, "verify", "--use-report-image", "--report", report, "--repo", repo, "--out", outDir, "--sign-key", privatePath)
	if code != ExitOK {
		t.Fatalf("signed verify code=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	b := readBundle(t, outDir)
	if b.Signature == nil || b.Signature.Scheme != "ed25519" {
		t.Fatalf("signature = %+v", b.Signature)
	}
	bundlePath := filepath.Join(outDir, "bundle.json")
	// Redaction must hold for the stored log and all bundle fields.
	rawBundle, _ := os.ReadFile(bundlePath)
	if strings.Contains(string(rawBundle), "ghp_aaaaaaaa") {
		t.Fatal("canary GitHub token leaked into bundle.json")
	}
	if data, _ := os.ReadFile(filepath.Join(outDir, "logs", "before-1.log")); strings.Contains(string(data), "ghp_aaaaaaaa") {
		t.Fatal("canary GitHub token leaked into stored log")
	}

	code, stdout, stderr = runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundlePath, "--public-key", publicPath)
	if code != ExitOK || !strings.Contains(stdout, "Signature: VERIFIED") {
		t.Fatalf("bundle verify: code=%d out=%q err=%q", code, stdout, stderr)
	}

	// Without a public key, signed bundles are integrity-checked but the
	// signature must be reported as NOT verified.
	code, stdout, stderr = runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundlePath)
	if code != ExitOK || !strings.Contains(stderr, "NOT verified") {
		t.Fatalf("bundle verify without key: code=%d out=%q err=%q", code, stdout, stderr)
	}

	// Tampering with a signed field must fail both ID and signature checks.
	tamperedPath := filepath.Join(cwd, "tampered.json")
	tampered := strings.Replace(string(rawBundle), `"verdict": "reproduced"`, `"verdict": "not_reproduced"`, 1)
	if tampered == string(rawBundle) {
		t.Fatal("could not construct tampered bundle")
	}
	if err := os.WriteFile(tamperedPath, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, Deps{}, "bundle", "verify", "--bundle", tamperedPath, "--public-key", publicPath); code != ExitError {
		t.Fatalf("tampered bundle verification code=%d, want 1", code)
	}

	// A valid bundle signed by a different key must fail.
	otherKeys := filepath.Join(cwd, "other-keys")
	if code, _, stderr := runCLI(t, Deps{}, "keygen", "--out", otherKeys); code != ExitOK {
		t.Fatalf("second keygen: %s", stderr)
	}
	if code, _, _ := runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundlePath, "--public-key", filepath.Join(otherKeys, "ed25519-public.pem")); code != ExitError {
		t.Fatalf("wrong public key verification code=%d, want 1", code)
	}
}

func TestUnsignedBundleAndTamperDetection(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest})
	outDir := filepath.Join(t.TempDir(), "bundle")
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		return fakeResult(1, "signal"), nil
	})
	code, _, stderr := runCLI(t, Deps{Runner: runner}, "verify", "--use-report-image", "--report", report, "--repo", repo, "--out", outDir)
	if code != ExitOK {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	bundlePath := filepath.Join(outDir, "bundle.json")
	code, stdout, stderr := runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundlePath)
	if code != ExitOK || !strings.Contains(stdout, "unsigned bundle") {
		t.Fatalf("unsigned bundle verify: code=%d out=%q err=%q", code, stdout, stderr)
	}
	// A signed bundle with no public key must be rejected by the key-requiring
	// path (this bundle is unsigned, so --public-key must fail).
	keysDir := filepath.Join(t.TempDir(), "keys")
	if code, _, stderr := runCLI(t, Deps{}, "keygen", "--out", keysDir); code != ExitOK {
		t.Fatalf("keygen: %s", stderr)
	}
	if code, _, _ := runCLI(t, Deps{}, "bundle", "verify", "--bundle", bundlePath, "--public-key", filepath.Join(keysDir, "ed25519-public.pem")); code != ExitError {
		t.Fatalf("unsigned bundle with public key should fail, got %d", code)
	}
	// Modifying content without re-sealing must be detected by bundle_id.
	raw, _ := os.ReadFile(bundlePath)
	tampered := strings.Replace(string(raw), `"verdict": "reproduced"`, `"verdict": "not_reproduced"`, 1)
	if tampered == string(raw) {
		t.Fatal("could not tamper verdict")
	}
	tamperedPath := filepath.Join(t.TempDir(), "tampered.json")
	if err := os.WriteFile(tamperedPath, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, Deps{}, "bundle", "verify", "--bundle", tamperedPath); code != ExitError {
		t.Fatalf("tampered unsigned bundle verification code=%d, want 1", code)
	}
	// Unknown fields must be rejected rather than silently ignored.
	unknown := strings.Replace(string(raw), `"schema_version": "0.1.0",`, `"schema_version": "0.1.0", "unexpected": true,`, 1)
	if unknown == string(raw) {
		t.Fatal("could not construct unknown-field bundle")
	}
	unknownPath := filepath.Join(t.TempDir(), "unknown.json")
	if err := os.WriteFile(unknownPath, []byte(unknown), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, Deps{}, "bundle", "verify", "--bundle", unknownPath); code != ExitError {
		t.Fatalf("unknown-field bundle verification code=%d, want 1", code)
	}
}

func TestExitCodeMapping(t *testing.T) {
	cases := map[string]int{
		model.VerdictReproduced:       ExitOK,
		model.VerdictNotReproduced:    ExitNotReproduced,
		model.VerdictNeedsInformation: ExitNeedsInformation,
		model.VerdictInconclusive:     ExitInconclusive,
		"something-else":              ExitError,
	}
	for verdict, want := range cases {
		if got := exitForVerdict(verdict); got != want {
			t.Errorf("exitForVerdict(%q) = %d, want %d", verdict, got, want)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	cases := [][]string{
		{},
		{"nope"},
		{"verify"},
		{"verify", "--report", "x", "--runs", "0"},
		{"verify", "--report", "x", "--runs", "51"},
		{"verify", "--report", "x", "extra"},
		{"verify", "--bogus"},
		{"bundle"},
		{"bundle", "nope"},
		{"bundle", "verify"},
		{"keygen", "--out", ""},
		{"version", "extra"},
	}
	for _, args := range cases {
		code, _, _ := runCLI(t, Deps{}, args...)
		if code != ExitError {
			t.Errorf("%v: code=%d, want %d", args, code, ExitError)
		}
	}
}

func TestBundleVerifyReportsInvalidJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(t, Deps{}, "bundle", "verify", "--bundle", path)
	if code != ExitError || !strings.Contains(stderr, "FAILED") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestSignKeyErrorsAreOperational(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest})
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		return fakeResult(1, "signal"), nil
	})
	badKey := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(badKey, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(t, Deps{Runner: runner}, "verify", "--use-report-image", "--report", report, "--repo", repo, "--out", filepath.Join(t.TempDir(), "out"), "--sign-key", badKey)
	if code != ExitError || !strings.Contains(stderr, "parse signing key") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}
