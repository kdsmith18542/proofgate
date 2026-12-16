package assist

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func writeKeyFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newTestClient(t *testing.T, endpoint, modelName string, timeout time.Duration) *Client {
	t.Helper()
	client, err := NewClient(endpoint, modelName, writeKeyFile(t, "key-123\n"), timeout)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

func TestNewClientValidation(t *testing.T) {
	key := writeKeyFile(t, "  secret-key  \n")
	client, err := NewClient("https://api.example.invalid/v1/chat/completions?api-version=1", "model-1", key, 5*time.Second)
	if err != nil {
		t.Fatalf("NewClient https: %v", err)
	}
	if client.apiKey != "secret-key" || client.Model() != "model-1" {
		t.Fatalf("client fields = key %q model %q", client.apiKey, client.Model())
	}
	if strings.Contains(client.EndpointLabel(), "api-version") || client.EndpointLabel() != "https://api.example.invalid/v1/chat/completions" {
		t.Fatalf("endpoint label = %q", client.EndpointLabel())
	}
	if _, err := NewClient("http://127.0.0.1:1234/v1/chat", "m", key, time.Second); err != nil {
		t.Fatalf("loopback http should be allowed: %v", err)
	}
	if _, err := NewClient("http://localhost/v1/chat", "m", key, time.Second); err != nil {
		t.Fatalf("localhost http should be allowed: %v", err)
	}
	if _, err := NewClient("http://[::1]:1234/v1/chat", "m", key, time.Second); err != nil {
		t.Fatalf("ipv6 loopback http should be allowed: %v", err)
	}

	endpointCases := []string{
		"",
		" https://api.example.invalid/v1",
		"https://api.example.invalid/v1\n",
		"ftp://api.example.invalid/v1",
		"http://api.example.invalid/v1",
		"https://user:pass@api.example.invalid/v1",
		"https://api.example.invalid/v1#frag",
		"not a url",
		"https:///v1",
	}
	for _, endpoint := range endpointCases {
		if _, err := NewClient(endpoint, "m", key, time.Second); err == nil {
			t.Errorf("NewClient(%q) succeeded; want error", endpoint)
		}
	}
	modelCases := []string{"", " m", "m ", "m\n", "m\x00x", strings.Repeat("a", 201)}
	for _, model := range modelCases {
		if _, err := NewClient("https://api.example.invalid/v1", model, key, time.Second); err == nil {
			t.Errorf("NewClient model %q succeeded; want error", model)
		}
	}
	if _, err := NewClient("https://api.example.invalid/v1", "m", key, 0); err == nil {
		t.Fatal("zero timeout should fail")
	}

	dir := t.TempDir()
	keyCases := map[string]string{
		"missing":   filepath.Join(dir, "missing"),
		"directory": dir,
		"empty":     writeKeyFile(t, ""),
		"blank":     writeKeyFile(t, " \n\t"),
		"newline":   writeKeyFile(t, "key\nsecond"),
		"control":   writeKeyFile(t, "key\x01x"),
	}
	for name, path := range keyCases {
		t.Run("key "+name, func(t *testing.T) {
			if _, err := NewClient("https://api.example.invalid/v1", "m", path, time.Second); err == nil {
				t.Fatalf("NewClient accepted key %s", name)
			}
		})
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, make([]byte, maxKeyFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewClient("https://api.example.invalid/v1", "m", big, time.Second); err == nil {
		t.Fatal("oversize key file should fail")
	}
	if _, err := NewClient("https://api.example.invalid/v1", "m", "", time.Second); err == nil {
		t.Fatal("empty key path should fail")
	}
}

func TestClientChatSuccess(t *testing.T) {
	var gotAuth, gotMethod, gotContentType string
	var gotRequest chatRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		if err := json.NewDecoder(r.Body).Decode(&gotRequest); err != nil {
			t.Errorf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"{\"action\":\"stop\",\"reason\":\"ok\"}"}}]}`)
	}))
	defer server.Close()

	client := newTestClient(t, server.URL+"/v1/chat/completions", "model-x", 5*time.Second)
	content, err := client.Chat(context.Background(), []Message{
		{Role: "system", Content: "system text"},
		{Role: "user", Content: "user text"},
	})
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}
	if content != `{"action":"stop","reason":"ok"}` {
		t.Fatalf("content = %q", content)
	}
	if gotMethod != http.MethodPost || gotContentType != "application/json" || gotAuth != "Bearer key-123" {
		t.Fatalf("request headers/method = method %q content-type %q auth %q", gotMethod, gotContentType, gotAuth)
	}
	if gotRequest.Model != "model-x" || len(gotRequest.Messages) != 2 || gotRequest.Messages[0].Content != "system text" {
		t.Fatalf("request = %+v", gotRequest)
	}
	if strings.Contains(client.EndpointLabel(), "key-123") {
		t.Fatal("API key leaked into endpoint label")
	}
}

func TestClientChatErrors(t *testing.T) {
	t.Run("non-200", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":{"message":"bad key key-123\nsecond line"}}`)
		}))
		defer server.Close()
		client := newTestClient(t, server.URL+"/chat", "m", time.Second)
		_, err := client.Chat(context.Background(), []Message{{Role: "user", Content: "hi"}})
		if err == nil || !strings.Contains(err.Error(), "HTTP 401") || !strings.Contains(err.Error(), "bad key [REDACTED] second line") {
			t.Fatalf("error = %v", err)
		}
		if strings.Contains(err.Error(), "key-123") {
			t.Fatalf("API key leaked into error: %v", err)
		}
	})
	t.Run("malformed response", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{not json`)
		}))
		defer server.Close()
		client := newTestClient(t, server.URL+"/chat", "m", time.Second)
		if _, err := client.Chat(context.Background(), []Message{{Role: "user", Content: "hi"}}); err == nil || !strings.Contains(err.Error(), "parse assistant API response") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("trailing JSON data", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"{}"}}]} {}`)
		}))
		defer server.Close()
		client := newTestClient(t, server.URL+"/chat", "m", time.Second)
		if _, err := client.Chat(context.Background(), []Message{{Role: "user", Content: "hi"}}); err == nil || !strings.Contains(err.Error(), "parse assistant API response") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("key echoed in content is scrubbed", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := json.Marshal(map[string]any{
				"choices": []map[string]any{{"message": map[string]any{"content": `{"action":"stop","reason":"key-123"}`}}},
			})
			_, _ = w.Write(body)
		}))
		defer server.Close()
		client := newTestClient(t, server.URL+"/chat", "m", time.Second)
		content, err := client.Chat(context.Background(), []Message{{Role: "user", Content: "hi"}})
		if err != nil {
			t.Fatalf("Chat: %v", err)
		}
		if strings.Contains(content, "key-123") || !strings.Contains(content, "[REDACTED]") {
			t.Fatalf("content = %q", content)
		}
	})
	t.Run("no choices", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"choices":[]}`)
		}))
		defer server.Close()
		client := newTestClient(t, server.URL+"/chat", "m", time.Second)
		if _, err := client.Chat(context.Background(), []Message{{Role: "user", Content: "hi"}}); err == nil || !strings.Contains(err.Error(), "no choices") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("empty content", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"choices":[{"message":{"content":""}}]}`)
		}))
		defer server.Close()
		client := newTestClient(t, server.URL+"/chat", "m", time.Second)
		if _, err := client.Chat(context.Background(), []Message{{Role: "user", Content: "hi"}}); err == nil || !strings.Contains(err.Error(), "empty message content") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("oversized response body", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(strings.Repeat("a", maxResponseBodyBytes+1)))
		}))
		defer server.Close()
		client := newTestClient(t, server.URL+"/chat", "m", time.Second)
		if _, err := client.Chat(context.Background(), []Message{{Role: "user", Content: "hi"}}); err == nil || !strings.Contains(err.Error(), "larger than") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("oversized content", func(t *testing.T) {
		content, _ := json.Marshal(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"content": strings.Repeat("a", maxModelContentBytes+1)}}},
		})
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(content)
		}))
		defer server.Close()
		client := newTestClient(t, server.URL+"/chat", "m", time.Second)
		if _, err := client.Chat(context.Background(), []Message{{Role: "user", Content: "hi"}}); err == nil || !strings.Contains(err.Error(), "content is larger") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("redirect refused", func(t *testing.T) {
		var redirected atomic.Int32
		other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirected.Add(1)
			_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"{}"}}]}`)
		}))
		defer other.Close()
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+"/chat", http.StatusFound)
		}))
		defer server.Close()
		client := newTestClient(t, server.URL+"/chat", "m", time.Second)
		_, err := client.Chat(context.Background(), []Message{{Role: "user", Content: "hi"}})
		if err == nil || !strings.Contains(err.Error(), "redirect") {
			t.Fatalf("error = %v", err)
		}
		if redirected.Load() != 0 {
			t.Fatalf("redirect target was called %d times", redirected.Load())
		}
	})
	t.Run("timeout", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(2 * time.Second):
			case <-r.Context().Done():
			}
		}))
		defer server.Close()
		client := newTestClient(t, server.URL+"/chat", "m", 100*time.Millisecond)
		_, err := client.Chat(context.Background(), []Message{{Role: "user", Content: "hi"}})
		if err == nil || !strings.Contains(err.Error(), "timed out after 100ms") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("canceled context", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}))
		defer server.Close()
		client := newTestClient(t, server.URL+"/chat", "m", time.Second)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := client.Chat(ctx, []Message{{Role: "user", Content: "hi"}})
		if err == nil || !strings.Contains(err.Error(), "canceled") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("nil client", func(t *testing.T) {
		var c *Client
		if _, err := c.Chat(context.Background(), nil); err == nil {
			t.Fatal("nil client should fail")
		}
	})
	t.Run("request error unwrap", func(t *testing.T) {
		if err := requestErrorDetail(errors.New("plain")); err == nil || err.Error() != "plain" {
			t.Fatalf("requestErrorDetail = %v", err)
		}
	})
}
