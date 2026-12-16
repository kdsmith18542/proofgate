package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proofgate/internal/model"
	"proofgate/internal/sandbox"
)

func TestVerifyIsolationGvisorProfile(t *testing.T) {
	cases := []struct {
		name   string
		config string
		args   []string
	}{
		{name: "cli flag", args: []string{"--isolation", "gvisor"}},
		{name: "config", config: "isolation: gvisor\n"},
		{name: "cli overrides config", config: "isolation: docker\n", args: []string{"--isolation", "gvisor"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cwd := chdirTemp(t)
			if tc.config != "" {
				if err := os.WriteFile(filepath.Join(cwd, "proofgate.yml"), []byte(tc.config), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			repo, base, _ := newTestRepo(t)
			report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest, runsSet: true, runs: 1})
			outDir := filepath.Join(t.TempDir(), "bundle")
			runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
				return fakeResult(1, "signal"), nil
			})
			args := append([]string{"verify", "--report", report, "--repo", repo, "--out", outDir}, tc.args...)
			code, stdout, stderr := runCLI(t, Deps{Runner: runner}, args...)
			if code != ExitOK {
				t.Fatalf("code=%d stderr=%s stdout=%s", code, stderr, stdout)
			}
			if len(runner.checkedRuntimes) != 1 || runner.checkedRuntimes[0] != "runsc" {
				t.Fatalf("checked runtimes = %v, want [runsc]", runner.checkedRuntimes)
			}
			if len(runner.calls) != 1 || runner.calls[0].Runtime != "runsc" {
				t.Fatalf("runner specs = %+v, want Runtime runsc", runner.calls)
			}
			b := readBundle(t, outDir)
			if b.Environment.Isolation != "gvisor" {
				t.Fatalf("environment isolation = %q, want gvisor", b.Environment.Isolation)
			}
			found := false
			for _, lim := range b.Limitations {
				if strings.Contains(lim, "gVisor container runtime (runsc)") {
					found = true
				}
			}
			if !found {
				t.Fatalf("gVisor limitation missing: %v", b.Limitations)
			}
		})
	}
}

func TestVerifyIsolationDockerDefaultDoesNotPassRuntime(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest, runsSet: true, runs: 1})
	outDir := filepath.Join(t.TempDir(), "bundle")
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		return fakeResult(1, "signal"), nil
	})
	code, stdout, stderr := runCLI(t, Deps{Runner: runner}, "verify", "--report", report, "--repo", repo, "--out", outDir)
	if code != ExitOK {
		t.Fatalf("code=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	if len(runner.checkedRuntimes) != 0 {
		t.Fatalf("default docker isolation should not call CheckRuntime: %v", runner.checkedRuntimes)
	}
	if len(runner.calls) != 1 || runner.calls[0].Runtime != "" {
		t.Fatalf("runner specs = %+v, want empty Runtime", runner.calls)
	}
	b := readBundle(t, outDir)
	if b.Environment.Isolation != "docker" {
		t.Fatalf("environment isolation = %q, want docker", b.Environment.Isolation)
	}
}

func TestVerifyIsolationGVisorFailClosed(t *testing.T) {
	t.Run("runtime unavailable", func(t *testing.T) {
		chdirTemp(t)
		repo, base, _ := newTestRepo(t)
		report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest, runsSet: true, runs: 1})
		outDir := filepath.Join(t.TempDir(), "bundle")
		runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
			return fakeResult(1, "signal"), nil
		})
		runner.checkRuntimeErr = errors.New(`docker runtime "runsc" is not available on this daemon`)
		code, _, stderr := runCLI(t, Deps{Runner: runner}, "verify",
			"--report", report, "--repo", repo, "--out", outDir, "--isolation", "gvisor")
		if code != ExitError {
			t.Fatalf("code=%d, want %d; stderr=%s", code, ExitError, stderr)
		}
		if !strings.Contains(stderr, "requested isolation \"gvisor\"") || !strings.Contains(stderr, "never silently falls back") {
			t.Fatalf("stderr = %q", stderr)
		}
		if len(runner.calls) != 0 {
			t.Fatalf("runner calls = %d, want 0", len(runner.calls))
		}
		if _, err := os.Stat(filepath.Join(outDir, "bundle.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("bundle should not be written when runtime is unavailable (err=%v)", err)
		}
	})
	t.Run("runner cannot verify runtime", func(t *testing.T) {
		chdirTemp(t)
		repo, base, _ := newTestRepo(t)
		report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest, runsSet: true, runs: 1})
		code, _, stderr := runCLI(t, Deps{Runner: noRuntimeCheckRunner{}}, "verify",
			"--report", report, "--repo", repo, "--isolation", "gvisor")
		if code != ExitError || !strings.Contains(stderr, "refusing to fall back") {
			t.Fatalf("code=%d stderr=%q", code, stderr)
		}
	})
	t.Run("invalid flag and config", func(t *testing.T) {
		cwd := chdirTemp(t)
		repo, base, _ := newTestRepo(t)
		report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest})
		code, _, stderr := runCLI(t, Deps{Runner: newFakeRunner(nil)}, "verify",
			"--report", report, "--repo", repo, "--isolation", "firecracker")
		if code != ExitError || !strings.Contains(stderr, "--isolation") {
			t.Fatalf("invalid flag: code=%d stderr=%q", code, stderr)
		}
		if err := os.WriteFile(filepath.Join(cwd, "proofgate.yml"), []byte("isolation: firecracker\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, _, stderr = runCLI(t, Deps{Runner: newFakeRunner(nil)}, "verify", "--report", report, "--repo", repo)
		if code != ExitError || !strings.Contains(stderr, "isolation") {
			t.Fatalf("invalid config: code=%d stderr=%q", code, stderr)
		}
	})
}

func TestVerifyIsolationGVisorAppliesToAssistantSandbox(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{
		base:     base,
		image:    testImageDigest,
		noRecipe: true,
	})
	modelServer := &cliModelServer{responses: []string{
		`{"action":"run","command":["sh","-c","printf agent"],"reason":"inspect"}`,
		`{"action":"recipe","recipe":{"type":"shell","command":["sh","-c","exit 1"]},"reason":"done"}`,
	}}
	server := modelServer.start(t)
	defer server.Close()
	policyPath := writeAssistTestFile(t, "policy.yml", assistPolicyYAML("github.com/example/proofgate-test"))
	keyPath := writeAssistTestFile(t, "key", "test-key\n")
	outDir := filepath.Join(t.TempDir(), "bundle")
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		if call == 1 {
			return fakeResult(0, "agent output"), nil
		}
		return fakeResult(1, "signal"), nil
	})
	code, stdout, stderr := runCLI(t, Deps{Runner: runner}, "verify",
		"--report", report, "--repo", repo, "--out", outDir, "--runs", "1", "--isolation", "gvisor",
		"--assist", "--assist-policy", policyPath,
		"--assist-endpoint", server.URL+"/chat", "--assist-model", "m", "--assist-key-file", keyPath,
		"--assist-log", filepath.Join(t.TempDir(), "assist.log"),
	)
	if code != ExitOK {
		t.Fatalf("code=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	if len(runner.checkedRuntimes) != 1 || runner.checkedRuntimes[0] != "runsc" {
		t.Fatalf("checked runtimes = %v", runner.checkedRuntimes)
	}
	if len(runner.calls) != 2 {
		t.Fatalf("runner calls = %d, want 2", len(runner.calls))
	}
	for i, spec := range runner.calls {
		if spec.Runtime != "runsc" {
			t.Errorf("call %d Runtime = %q, want runsc", i+1, spec.Runtime)
		}
	}
	b := readBundle(t, outDir)
	if b.Verdict != model.VerdictReproduced || b.Environment.Isolation != "gvisor" {
		t.Fatalf("bundle verdict=%s environment=%+v", b.Verdict, b.Environment)
	}
}

type noRuntimeCheckRunner struct{}

func (noRuntimeCheckRunner) Check(context.Context) (sandbox.Info, error) {
	return sandbox.Info{Version: "27.0.0-test", OS: "linux", Arch: "amd64"}, nil
}

func (noRuntimeCheckRunner) Run(context.Context, sandbox.Spec) (sandbox.Result, error) {
	return sandbox.Result{}, errors.New("run should not be called")
}
