package assist

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"proofgate/internal/model"
	"proofgate/internal/sandbox"
)

type scriptResponse struct {
	status  int
	content string
	rawBody string
}

type scriptedModel struct {
	mu        sync.Mutex
	requests  []chatRequest
	responses []scriptResponse
	calls     int
}

func completionBody(content string) string {
	data, _ := json.Marshal(map[string]any{
		"choices": []map[string]any{{"message": map[string]any{"content": content}}},
	})
	return string(data)
}

func (s *scriptedModel) server(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req chatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			s.mu.Lock()
			s.requests = append(s.requests, chatRequest{})
			s.mu.Unlock()
			t.Errorf("decode chat request: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.requests = append(s.requests, req)
		idx := s.calls
		s.calls++
		var resp scriptResponse
		if idx < len(s.responses) {
			resp = s.responses[idx]
		} else {
			resp = scriptResponse{status: http.StatusInternalServerError, content: "unexpected model call"}
		}
		s.mu.Unlock()
		if resp.status != 0 && resp.status != http.StatusOK {
			w.WriteHeader(resp.status)
			_, _ = w.Write([]byte(resp.rawBody))
			return
		}
		body := resp.rawBody
		if body == "" {
			body = completionBody(resp.content)
		}
		_, _ = w.Write([]byte(body))
	}))
}

func (s *scriptedModel) recorded() []chatRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]chatRequest(nil), s.requests...)
}

type fakeAssistRunner struct {
	mu    sync.Mutex
	specs []sandbox.Spec
	run   func(call int, spec sandbox.Spec) (sandbox.Result, error)
}

func (f *fakeAssistRunner) Run(_ context.Context, spec sandbox.Spec) (sandbox.Result, error) {
	f.mu.Lock()
	f.specs = append(f.specs, spec)
	call := len(f.specs)
	f.mu.Unlock()
	if f.run != nil {
		return f.run(call, spec)
	}
	return sandbox.Result{ExitCode: 0, DurationMS: 3, Log: []byte("ok\n")}, nil
}

func (f *fakeAssistRunner) recorded() []sandbox.Spec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sandbox.Spec(nil), f.specs...)
}

func testAssistRequest(t *testing.T) Request {
	t.Helper()
	return Request{
		Claim: model.Claim{
			Summary:      "Synthetic claim about malformed coupons.",
			Source:       model.SourceManual,
			ReportSHA256: strings.Repeat("a", 64),
		},
		Subject: model.Subject{
			Repo:       "example.invalid/demo",
			BaseCommit: strings.Repeat("b", 40),
			HeadCommit: strings.Repeat("c", 40),
		},
		ReportText:    []byte("report body with token=ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"),
		BaseCommit:    strings.Repeat("b", 40),
		SnapshotDir:   t.TempDir(),
		ImageRef:      "sha256:" + strings.Repeat("d", 64),
		Runtime:       "runsc",
		Limits:        model.Limits{TimeoutSeconds: 30, MemoryMB: 256, CPUMillis: 1000},
		PidsLimit:     64,
		TmpfsMB:       32,
		LogLimitBytes: 256 << 10,
	}
}

func TestCompleteRunThenRecipeAndRedactsOutputToModelAndLog(t *testing.T) {
	modelScript := &scriptedModel{responses: []scriptResponse{
		{content: "```json\n{\"action\":\"run\",\"command\":[\"sh\",\"-c\",\"cat repro/note\"],\"reason\":\"inspect token=ghp_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}\n```"},
		{content: `{"action":"recipe","recipe":{"type":"shell","command":["sh","-c","grep -q bug /workspace/file"],"working_dir":"/workspace","expected_before_exit_code":1,"expected_after_exit_code":0},"reason":"done"}`},
	}}
	server := modelScript.server(t)
	defer server.Close()
	client := newTestClient(t, server.URL+"/v1/chat/completions", "test-model", 5*time.Second)
	runner := &fakeAssistRunner{run: func(call int, spec sandbox.Spec) (sandbox.Result, error) {
		return sandbox.Result{
			ExitCode:   0,
			DurationMS: 12,
			Log:        []byte("note contents\napi_token=ghp_cccccccccccccccccccccccccccccccccccc\n"),
		}, nil
	}}
	req := testAssistRequest(t)
	outcome, err := Complete(context.Background(), client, runner, req, 4)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if !outcome.HasRecipe || outcome.Steps != 2 || outcome.LogTruncated {
		t.Fatalf("outcome = %+v", outcome)
	}
	if outcome.Recipe.Type != "shell" || len(outcome.Recipe.Command) != 3 || outcome.Recipe.Command[0] != "sh" || outcome.Recipe.WorkingDir != "/workspace" {
		t.Fatalf("outcome recipe = %+v", outcome.Recipe)
	}
	if outcome.Recipe.ExpectedBeforeExitCode == nil || *outcome.Recipe.ExpectedBeforeExitCode != 1 ||
		outcome.Recipe.ExpectedAfterExitCode == nil || *outcome.Recipe.ExpectedAfterExitCode != 0 {
		t.Fatalf("expected codes = %+v", outcome.Recipe)
	}

	specs := runner.recorded()
	if len(specs) != 1 {
		t.Fatalf("runner specs = %d, want 1", len(specs))
	}
	spec := specs[0]
	if spec.ImageRef != req.ImageRef || spec.WorkingDir != "/workspace" || spec.SnapshotDir != req.SnapshotDir ||
		spec.Runtime != req.Runtime || spec.PidsLimit != req.PidsLimit || spec.TmpfsMB != req.TmpfsMB || spec.LogLimitBytes != req.LogLimitBytes {
		t.Fatalf("sandbox spec = %+v", spec)
	}
	if len(spec.Command) != 3 || spec.Command[0] != "sh" || spec.Command[1] != "-c" || spec.Command[2] != "cat repro/note" {
		t.Fatalf("sandbox command = %v", spec.Command)
	}

	requests := modelScript.recorded()
	if len(requests) != 2 {
		t.Fatalf("model requests = %d, want 2", len(requests))
	}
	first := requests[0]
	if len(first.Messages) != 2 || first.Messages[0].Role != "system" || first.Messages[1].Role != "user" {
		t.Fatalf("first request messages = %+v", first.Messages)
	}
	if !strings.Contains(first.Messages[0].Content, "untrusted data") || !strings.Contains(first.Messages[0].Content, "at most 4") {
		t.Fatalf("system prompt = %q", first.Messages[0].Content)
	}
	if !strings.Contains(first.Messages[1].Content, "Synthetic claim") || !strings.Contains(first.Messages[1].Content, "example.invalid/demo") {
		t.Fatalf("user prompt missing context: %q", first.Messages[1].Content)
	}
	if strings.Contains(first.Messages[1].Content, "ghp_aaaaaaaa") || !strings.Contains(first.Messages[1].Content, "[REDACTED]") {
		t.Fatalf("user prompt report text was not redacted: %q", first.Messages[1].Content)
	}
	second := requests[1]
	if len(second.Messages) != 4 || second.Messages[2].Role != "assistant" || second.Messages[3].Role != "user" {
		t.Fatalf("second request messages = %+v", second.Messages)
	}
	resultMessage := second.Messages[3].Content
	if !strings.Contains(resultMessage, "exit_code: 0") || !strings.Contains(resultMessage, "note contents") {
		t.Fatalf("result message = %q", resultMessage)
	}
	if strings.Contains(resultMessage, "ghp_cccc") || !strings.Contains(resultMessage, "[REDACTED]") {
		t.Fatalf("command output sent to model was not redacted: %q", resultMessage)
	}

	logText := string(outcome.Log)
	for _, want := range []string{
		"ProofGate assistant action log",
		"claim_source=manual repository=example.invalid/demo",
		"model=test-model endpoint=",
		"max_steps=4",
		"step 1: model request messages=2",
		"step 1: action=run",
		"step 1: command result exit_code=0 timed_out=false",
		"step 2: action=recipe",
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("action log missing %q\nlog:\n%s", want, logText)
		}
	}
	for _, canary := range []string{"ghp_aaaaaaaa", "ghp_bbbbbbbb", "ghp_cccccccc", "key-123"} {
		if strings.Contains(logText, canary) {
			t.Errorf("action log leaked %q:\n%s", canary, logText)
		}
	}
}

func TestCompleteMaxStepsAndStop(t *testing.T) {
	t.Run("max steps", func(t *testing.T) {
		modelScript := &scriptedModel{responses: []scriptResponse{
			{content: `{"action":"run","command":["sh","-c","true"]}`},
			{content: `{"action":"run","command":["sh","-c","true"]}`},
		}}
		server := modelScript.server(t)
		defer server.Close()
		client := newTestClient(t, server.URL+"/chat", "m", time.Second)
		runner := &fakeAssistRunner{}
		outcome, err := Complete(context.Background(), client, runner, testAssistRequest(t), 2)
		if !errors.Is(err, ErrNoRecipe) || !strings.Contains(err.Error(), "within 2 step(s)") {
			t.Fatalf("err = %v, want ErrNoRecipe", err)
		}
		if outcome.HasRecipe || outcome.Steps != 2 || len(runner.recorded()) != 2 {
			t.Fatalf("outcome = %+v runner calls = %d", outcome, len(runner.recorded()))
		}
		if !strings.Contains(string(outcome.Log), "reached max_steps=2 without a recipe") {
			t.Fatalf("log = %s", outcome.Log)
		}
	})
	t.Run("stop", func(t *testing.T) {
		modelScript := &scriptedModel{responses: []scriptResponse{{content: `{"action":"stop","reason":"cannot find a reproducible path"}`}}}
		server := modelScript.server(t)
		defer server.Close()
		client := newTestClient(t, server.URL+"/chat", "m", time.Second)
		runner := &fakeAssistRunner{}
		outcome, err := Complete(context.Background(), client, runner, testAssistRequest(t), 3)
		if !errors.Is(err, ErrNoRecipe) || !strings.Contains(err.Error(), "cannot find a reproducible path") {
			t.Fatalf("err = %v", err)
		}
		if outcome.Steps != 1 || outcome.HasRecipe || len(runner.recorded()) != 0 {
			t.Fatalf("outcome = %+v", outcome)
		}
		if !strings.Contains(string(outcome.Log), "action=stop") {
			t.Fatalf("log = %s", outcome.Log)
		}
	})
}

func TestCompleteRejectsInvalidActionAndRecipeThenContinues(t *testing.T) {
	modelScript := &scriptedModel{responses: []scriptResponse{
		{content: "not json"},
		{content: `{"action":"recipe","recipe":{"type":"shell","command":["sh"],"expected_before_exit_code":1,"expected_after_exit_code":1}}`},
		{content: `{"action":"recipe","recipe":{"type":"go_test"}}`},
	}}
	server := modelScript.server(t)
	defer server.Close()
	client := newTestClient(t, server.URL+"/chat", "m", time.Second)
	runner := &fakeAssistRunner{}
	outcome, err := Complete(context.Background(), client, runner, testAssistRequest(t), 4)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if !outcome.HasRecipe || outcome.Steps != 3 || outcome.Recipe.Type != model.RecipeGoTest || len(outcome.Recipe.Command) != 0 {
		t.Fatalf("outcome = %+v", outcome)
	}
	if len(runner.recorded()) != 0 {
		t.Fatalf("runner calls = %d, want 0", len(runner.recorded()))
	}
	requests := modelScript.recorded()
	if len(requests) != 3 {
		t.Fatalf("requests = %d", len(requests))
	}
	secondUser := requests[1].Messages[len(requests[1].Messages)-1].Content
	if !strings.Contains(secondUser, "rejected") || !strings.Contains(secondUser, "single JSON action object") {
		t.Fatalf("second prompt correction = %q", secondUser)
	}
	thirdUser := requests[2].Messages[len(requests[2].Messages)-1].Content
	if !strings.Contains(thirdUser, "recipe was rejected") || !strings.Contains(thirdUser, "must differ") {
		t.Fatalf("third prompt correction = %q", thirdUser)
	}
	logText := string(outcome.Log)
	if !strings.Contains(logText, "invalid action rejected") || !strings.Contains(logText, "recipe rejected") {
		t.Fatalf("log missing rejections:\n%s", logText)
	}

	// A run action with no command is rejected without invoking the runner.
	modelScript2 := &scriptedModel{responses: []scriptResponse{
		{content: `{"action":"run","command":[]}`},
		{content: `{"action":"recipe","recipe":{"type":"shell","command":["sh","-c","exit 1"]}}`},
	}}
	server2 := modelScript2.server(t)
	defer server2.Close()
	client2 := newTestClient(t, server2.URL+"/chat", "m", time.Second)
	runner2 := &fakeAssistRunner{}
	outcome2, err := Complete(context.Background(), client2, runner2, testAssistRequest(t), 3)
	if err != nil || !outcome2.HasRecipe || len(runner2.recorded()) != 0 {
		t.Fatalf("empty command outcome=%+v err=%v runner=%d", outcome2, err, len(runner2.recorded()))
	}
	secondRequests := modelScript2.recorded()
	if len(secondRequests) != 2 || !strings.Contains(secondRequests[1].Messages[len(secondRequests[1].Messages)-1].Content, "command must be a non-empty argv array") {
		t.Fatalf("empty command correction missing")
	}
}

func TestCompleteRunnerAndModelErrors(t *testing.T) {
	t.Run("runner error is fed back", func(t *testing.T) {
		modelScript := &scriptedModel{responses: []scriptResponse{
			{content: `{"action":"run","command":["sh","-c","true"]}`},
			{content: `{"action":"recipe","recipe":{"type":"shell","command":["sh","-c","exit 1"]}}`},
		}}
		server := modelScript.server(t)
		defer server.Close()
		client := newTestClient(t, server.URL+"/chat", "m", time.Second)
		runner := &fakeAssistRunner{run: func(call int, spec sandbox.Spec) (sandbox.Result, error) {
			return sandbox.Result{}, errors.New("docker daemon exploded")
		}}
		outcome, err := Complete(context.Background(), client, runner, testAssistRequest(t), 3)
		if err != nil || !outcome.HasRecipe || outcome.Steps != 2 {
			t.Fatalf("outcome=%+v err=%v", outcome, err)
		}
		requests := modelScript.recorded()
		lastUser := requests[1].Messages[len(requests[1].Messages)-1].Content
		if !strings.Contains(lastUser, "could not be run in the sandbox") || !strings.Contains(lastUser, "docker daemon exploded") {
			t.Fatalf("runner error not fed back: %q", lastUser)
		}
		if !strings.Contains(string(outcome.Log), "command failed to run: docker daemon exploded") {
			t.Fatalf("log = %s", outcome.Log)
		}
	})
	t.Run("model HTTP failure is operational", func(t *testing.T) {
		modelScript := &scriptedModel{responses: []scriptResponse{{status: http.StatusInternalServerError, rawBody: "boom"}}}
		server := modelScript.server(t)
		defer server.Close()
		client := newTestClient(t, server.URL+"/chat", "m", time.Second)
		outcome, err := Complete(context.Background(), client, &fakeAssistRunner{}, testAssistRequest(t), 2)
		if err == nil || errors.Is(err, ErrNoRecipe) || !strings.Contains(err.Error(), "HTTP 500") {
			t.Fatalf("err = %v", err)
		}
		if outcome.Steps != 1 || !strings.Contains(string(outcome.Log), "model request failed: assistant API returned HTTP 500") {
			t.Fatalf("outcome = %+v log=%s", outcome, outcome.Log)
		}
	})
	t.Run("invalid client and request", func(t *testing.T) {
		if _, err := Complete(context.Background(), nil, &fakeAssistRunner{}, testAssistRequest(t), 1); err == nil {
			t.Fatal("nil client should fail")
		}
		modelScript := &scriptedModel{}
		server := modelScript.server(t)
		defer server.Close()
		client := newTestClient(t, server.URL+"/chat", "m", time.Second)
		if _, err := Complete(context.Background(), client, nil, testAssistRequest(t), 1); err == nil {
			t.Fatal("nil runner should fail")
		}
		req := testAssistRequest(t)
		req.ImageRef = ""
		if _, err := Complete(context.Background(), client, &fakeAssistRunner{}, req, 1); err == nil {
			t.Fatal("missing image ref should fail")
		}
		if _, err := Complete(context.Background(), client, &fakeAssistRunner{}, testAssistRequest(t), 0); err == nil {
			t.Fatal("zero max steps should fail")
		}
	})
}

func TestCompleteTruncatesActionLogAndPromptReport(t *testing.T) {
	modelScript := &scriptedModel{responses: []scriptResponse{
		{content: `{"action":"recipe","recipe":{"type":"shell","command":["sh","-c","exit 1"]}}`},
	}}
	server := modelScript.server(t)
	defer server.Close()
	client := newTestClient(t, server.URL+"/chat", "m", time.Second)
	req := testAssistRequest(t)
	req.LogLimitBytes = 180
	req.ReportText = []byte(strings.Repeat("r", maxReportPromptBytes+100))
	outcome, err := Complete(context.Background(), client, &fakeAssistRunner{}, req, 2)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if !outcome.LogTruncated || len(outcome.Log) > req.LogLimitBytes {
		t.Fatalf("log truncated=%v len=%d limit=%d", outcome.LogTruncated, len(outcome.Log), req.LogLimitBytes)
	}
	requests := modelScript.recorded()
	if len(requests) != 1 {
		t.Fatalf("requests = %d", len(requests))
	}
	userPrompt := requests[0].Messages[1].Content
	if !strings.Contains(userPrompt, "truncated to the first") || len(userPrompt) > maxReportPromptBytes+4096 {
		t.Fatalf("report prompt not bounded: len=%d", len(userPrompt))
	}
}
