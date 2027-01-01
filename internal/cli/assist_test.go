package cli

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"proofgate/internal/assist"
	"proofgate/internal/model"
	"proofgate/internal/sandbox"
)

type cliModelRequest struct {
	Model    string           `json:"model"`
	Messages []assist.Message `json:"messages"`
}

type cliModelServer struct {
	mu        sync.Mutex
	requests  []cliModelRequest
	auth      []string
	responses []string
	calls     int
	statuses  []int
}

func (s *cliModelServer) start(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req cliModelRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode model request: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.requests = append(s.requests, req)
		s.auth = append(s.auth, r.Header.Get("Authorization"))
		idx := s.calls
		s.calls++
		var content string
		status := http.StatusOK
		if idx < len(s.responses) {
			content = s.responses[idx]
		} else {
			content = `{"action":"stop","reason":"unexpected model call"}`
		}
		if idx < len(s.statuses) {
			status = s.statuses[idx]
		}
		s.mu.Unlock()
		if status != http.StatusOK {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":{"message":"synthetic model failure"}}`))
			return
		}
		body, _ := json.Marshal(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"content": content}}},
		})
		_, _ = w.Write(body)
	}))
}

func (s *cliModelServer) recorded() ([]cliModelRequest, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	reqs := append([]cliModelRequest(nil), s.requests...)
	auth := append([]string(nil), s.auth...)
	return reqs, auth
}

func writeAssistTestFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func assistPolicyYAML(repo string) string {
	return "version: 1\nenabled: true\nallow_report_sources: [manual]\nallow_repositories:\n  - " + repo + "\nmax_steps: 3\nrequest_timeout_seconds: 30\n"
}

func TestVerifyAssistCompletesMissingRecipeAndLogsActions(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{
		base:     base,
		image:    testImageDigest,
		noRecipe: true,
	})
	modelServer := &cliModelServer{responses: []string{
		`{"action":"run","command":["sh","-c","printf agent-output"],"reason":"inspect the repository"}`,
		`{"action":"recipe","recipe":{"type":"shell","command":["sh","-c","exit 1"],"working_dir":"/workspace","expected_before_exit_code":1,"expected_after_exit_code":0},"reason":"proposed recipe"}`,
	}}
	server := modelServer.start(t)
	defer server.Close()
	policyPath := writeAssistTestFile(t, "assist-policy.yml", assistPolicyYAML("github.com/example/proofgate-test"))
	keyPath := writeAssistTestFile(t, "assist-key", "test-secret-key\n")
	logPath := filepath.Join(t.TempDir(), "standalone-assist.log")
	outDir := filepath.Join(t.TempDir(), "bundle")
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		if call == 1 {
			// Agent exploration command.
			return fakeResult(0, "agent-output\napi_token=ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"), nil
		}
		// Deterministic verification run with the assistant recipe.
		return fakeResult(1, "vulnerable signal\n"), nil
	})

	code, stdout, stderr := runCLI(t, Deps{Runner: runner}, "verify", "--use-report-image",
		"--report", report,
		"--repo", repo,
		"--out", outDir,
		"--runs", "1",
		"--assist",
		"--assist-policy", policyPath,
		"--assist-endpoint", server.URL+"/v1/chat/completions",
		"--assist-model", "test-model",
		"--assist-key-file", keyPath,
		"--assist-log", logPath,
	)
	if code != ExitOK {
		t.Fatalf("code=%d, want 0\nstderr:\n%s\nstdout:\n%s", code, stderr, stdout)
	}
	if len(runner.calls) != 2 {
		t.Fatalf("runner calls = %d, want 2 (agent + verification)", len(runner.calls))
	}
	if runner.calls[0].Command[2] != "printf agent-output" || runner.calls[1].Command[2] != "exit 1" {
		t.Fatalf("runner commands = %v / %v", runner.calls[0].Command, runner.calls[1].Command)
	}
	for _, spec := range runner.calls {
		if spec.ImageRef != testImageDigest || spec.WorkingDir != "/workspace" || spec.SnapshotDir == "" {
			t.Errorf("runner spec = %+v", spec)
		}
	}

	requests, authHeaders := modelServer.recorded()
	if len(requests) != 2 {
		t.Fatalf("model requests = %d, want 2", len(requests))
	}
	for i, auth := range authHeaders {
		if auth != "Bearer test-secret-key" {
			t.Errorf("request %d Authorization = %q", i, auth)
		}
	}
	if requests[0].Model != "test-model" {
		t.Errorf("model = %q", requests[0].Model)
	}
	secondMessages := requests[1].Messages
	if len(secondMessages) < 2 {
		t.Fatalf("second request messages = %+v", secondMessages)
	}
	lastUser := secondMessages[len(secondMessages)-1].Content
	if !strings.Contains(lastUser, "exit_code: 0") || !strings.Contains(lastUser, "agent-output") {
		t.Fatalf("second request missing command result: %q", lastUser)
	}
	if strings.Contains(lastUser, "ghp_aaaaaaaa") || !strings.Contains(lastUser, "[REDACTED]") {
		t.Fatalf("agent output sent to model was not redacted: %q", lastUser)
	}

	b := readBundle(t, outDir)
	if b.Verdict != model.VerdictReproduced || b.Subject.BaseImageDigest != testImageDigest {
		t.Fatalf("bundle verdict=%s subject=%+v", b.Verdict, b.Subject)
	}
	foundAssistArtifact := false
	foundAssistLimit := false
	for _, artifact := range b.Artifacts {
		if artifact.Path == "logs/assist.log" {
			foundAssistArtifact = true
			if !artifact.Redacted || !strings.Contains(artifact.Description, "agent-assisted") {
				t.Errorf("assist artifact = %+v", artifact)
			}
		}
	}
	for _, lim := range b.Limitations {
		if strings.Contains(lim, "language-model assistant was used") {
			foundAssistLimit = true
		}
	}
	if !foundAssistArtifact || !foundAssistLimit {
		t.Fatalf("assist artifact/limitation missing: artifacts=%+v limitations=%v", b.Artifacts, b.Limitations)
	}

	standalone, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read standalone log: %v", err)
	}
	logText := string(standalone)
	for _, want := range []string{"ProofGate assistant action log", "step 1: action=run", "step 2: action=recipe", "test-model"} {
		if !strings.Contains(logText, want) {
			t.Errorf("standalone log missing %q:\n%s", want, logText)
		}
	}
	for _, canary := range []string{"ghp_aaaaaaaa", "test-secret-key"} {
		if strings.Contains(logText, canary) {
			t.Errorf("standalone log leaked %q", canary)
		}
		if strings.Contains(string(mustReadFile(t, filepath.Join(outDir, "logs", "assist.log"))), canary) {
			t.Errorf("bundle assist artifact leaked %q", canary)
		}
	}
	rawBundle, err := os.ReadFile(filepath.Join(outDir, "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{"ghp_aaaaaaaa", "test-secret-key"} {
		if strings.Contains(string(rawBundle), canary) {
			t.Errorf("bundle.json leaked %q", canary)
		}
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(logPath); err != nil {
			t.Fatal(err)
		} else if info.Mode().Perm() != 0o600 {
			t.Errorf("standalone log mode = %o, want 600", info.Mode().Perm())
		}
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestVerifyAssistOnlyUsedForMissingRecipe(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	// Complete report with recipe: --assist alone is accepted and no model call is made.
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest, runsSet: true, runs: 1})
	runner := newFakeRunner(func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		return fakeResult(1, "signal"), nil
	})
	outDir := filepath.Join(t.TempDir(), "bundle")
	code, stdout, stderr := runCLI(t, Deps{Runner: runner}, "verify", "--use-report-image", "--report", report, "--repo", repo, "--out", outDir, "--assist")
	if code != ExitOK {
		t.Fatalf("code=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("runner calls = %d, want 1", len(runner.calls))
	}
	b := readBundle(t, outDir)
	for _, artifact := range b.Artifacts {
		if artifact.Path == "logs/assist.log" {
			t.Fatalf("assist artifact written for complete report: %+v", artifact)
		}
	}

	// Missing recipe without --assist remains needs_information.
	missing := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest, noRecipe: true})
	code, _, stderr = runCLI(t, Deps{Runner: newFakeRunner(nil)}, "verify", "--use-report-image", "--report", missing, "--repo", repo)
	if code != ExitNeedsInformation || !strings.Contains(stderr, "recipe") {
		t.Fatalf("missing recipe without assist: code=%d stderr=%q", code, stderr)
	}
}

func TestVerifyAssistRequiresFlagsPolicyAndAllowsOnlyListed(t *testing.T) {
	chdirTemp(t)
	repo, base, _ := newTestRepo(t)
	report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest, noRecipe: true})
	keyPath := writeAssistTestFile(t, "key", "test-key\n")
	validPolicy := writeAssistTestFile(t, "policy.yml", assistPolicyYAML("github.com/example/proofgate-test"))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("model endpoint should not be called")
		http.Error(w, "unexpected", http.StatusInternalServerError)
	}))
	defer server.Close()

	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "missing assist flags",
			args: []string{"verify", "--use-report-image", "--report", report, "--repo", repo, "--assist"},
			want: "--assist-policy",
		},
		{
			name: "missing endpoint",
			args: []string{"verify", "--use-report-image", "--report", report, "--repo", repo, "--assist", "--assist-policy", validPolicy, "--assist-model", "m", "--assist-key-file", keyPath},
			want: "--assist-endpoint",
		},
		{
			name: "policy denies repository",
			args: []string{"verify", "--use-report-image", "--report", report, "--repo", repo, "--assist", "--assist-policy", writeAssistTestFile(t, "deny.yml", assistPolicyYAML("example.invalid/other")), "--assist-endpoint", server.URL, "--assist-model", "m", "--assist-key-file", keyPath},
			want: "assistant not allowed",
		},
		{
			name: "disabled policy",
			args: []string{"verify", "--use-report-image", "--report", report, "--repo", repo, "--assist", "--assist-policy", writeAssistTestFile(t, "disabled.yml", "version: 1\nenabled: false\nallow_report_sources: [manual]\nallow_repositories: [github.com/example/proofgate-test]\n"), "--assist-endpoint", server.URL, "--assist-model", "m", "--assist-key-file", keyPath},
			want: "disabled",
		},
		{
			name: "missing key file",
			args: []string{"verify", "--use-report-image", "--report", report, "--repo", repo, "--assist", "--assist-policy", validPolicy, "--assist-endpoint", server.URL, "--assist-model", "m", "--assist-key-file", filepath.Join(t.TempDir(), "missing-key")},
			want: "assist",
		},
		{
			name: "assist flag without assist",
			args: []string{"verify", "--use-report-image", "--report", report, "--repo", repo, "--assist-policy", validPolicy},
			want: "require --assist",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := newFakeRunner(nil)
			runner.checkErr = errors.New("docker should not be called")
			code, _, stderr := runCLI(t, Deps{Runner: runner}, tc.args...)
			if code != ExitError || !strings.Contains(stderr, tc.want) {
				t.Fatalf("code=%d stderr=%q, want error containing %q", code, stderr, tc.want)
			}
			if len(runner.calls) != 0 {
				t.Fatalf("runner calls = %d, want 0", len(runner.calls))
			}
		})
	}
}

func TestVerifyAssistStopAndModelFailure(t *testing.T) {
	t.Run("stop writes log and needs_information", func(t *testing.T) {
		chdirTemp(t)
		repo, base, _ := newTestRepo(t)
		report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest, noRecipe: true})
		modelServer := &cliModelServer{responses: []string{`{"action":"stop","reason":"cannot reproduce synthetically"}`}}
		server := modelServer.start(t)
		defer server.Close()
		policyPath := writeAssistTestFile(t, "policy.yml", assistPolicyYAML("github.com/example/proofgate-test"))
		keyPath := writeAssistTestFile(t, "key", "test-key\n")
		outDir := filepath.Join(t.TempDir(), "out")
		code, _, stderr := runCLI(t, Deps{Runner: newFakeRunner(nil)}, "verify", "--use-report-image",
			"--report", report, "--repo", repo, "--out", outDir,
			"--assist", "--assist-policy", policyPath,
			"--assist-endpoint", server.URL+"/chat", "--assist-model", "m", "--assist-key-file", keyPath,
		)
		if code != ExitNeedsInformation || !strings.Contains(stderr, "needs_information") || !strings.Contains(stderr, "cannot reproduce synthetically") {
			t.Fatalf("code=%d stderr=%q", code, stderr)
		}
		if _, err := os.Stat(filepath.Join(outDir, "bundle.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("bundle should not exist after stop (err=%v)", err)
		}
		defaultLog := filepath.Join(outDir, "assist.log")
		data, err := os.ReadFile(defaultLog)
		if err != nil {
			t.Fatalf("default standalone log missing: %v", err)
		}
		if !strings.Contains(string(data), "action=stop") {
			t.Fatalf("default standalone log = %s", data)
		}
	})
	t.Run("model failure is operational error", func(t *testing.T) {
		chdirTemp(t)
		repo, base, _ := newTestRepo(t)
		report := writeTestReport(t, t.TempDir(), reportOptions{base: base, image: testImageDigest, noRecipe: true})
		modelServer := &cliModelServer{responses: []string{""}, statuses: []int{http.StatusInternalServerError}}
		server := modelServer.start(t)
		defer server.Close()
		policyPath := writeAssistTestFile(t, "policy.yml", assistPolicyYAML("github.com/example/proofgate-test"))
		keyPath := writeAssistTestFile(t, "key", "test-key\n")
		logPath := filepath.Join(t.TempDir(), "assist.log")
		code, _, stderr := runCLI(t, Deps{Runner: newFakeRunner(nil)}, "verify", "--use-report-image",
			"--report", report, "--repo", repo,
			"--assist", "--assist-policy", policyPath,
			"--assist-endpoint", server.URL+"/chat", "--assist-model", "m", "--assist-key-file", keyPath,
			"--assist-log", logPath,
		)
		if code != ExitError || !strings.Contains(stderr, "assistant failed") || !strings.Contains(stderr, "HTTP 500") {
			t.Fatalf("code=%d stderr=%q", code, stderr)
		}
		if _, err := os.Stat(logPath); err != nil {
			t.Fatalf("assist log missing on failure: %v", err)
		}
		data, _ := os.ReadFile(logPath)
		if !strings.Contains(string(data), "model request failed") {
			t.Fatalf("log = %s", data)
		}
	})
}
