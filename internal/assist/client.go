package assist

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"proofgate/internal/redact"
)

const (
	maxKeyFileBytes      = 64 << 10
	maxRequestBytes      = 4 << 20
	maxResponseBodyBytes = 1 << 20
	maxModelContentBytes = 64 << 10
	maxErrorMessageBytes = 300
)

// Message is one chat message sent to the OpenAI-compatible endpoint.
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Client is a minimal OpenAI-compatible chat-completions HTTP client. It uses
// no SDK, follows no redirects, does not use environment proxies, and never
// logs or returns the API key.
type Client struct {
	endpoint      *url.URL
	endpointLabel string
	model         string
	apiKey        string
	timeout       time.Duration
	httpClient    *http.Client
}

// NewClient validates endpoint, modelName and keyFile and returns a client.
// The endpoint must be an absolute https URL, or http only for a loopback
// host (for local mocks/proxies). Embedded credentials, control characters and
// fragments are rejected. The API key is read from keyFile, never from an
// environment variable, and is not echoed in errors.
func NewClient(endpoint, modelName, keyFile string, timeout time.Duration) (*Client, error) {
	if timeout <= 0 {
		return nil, errors.New("assistant request timeout must be positive")
	}
	parsed, label, err := parseEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	if err := validateModelName(modelName); err != nil {
		return nil, err
	}
	key, err := readAPIKeyFile(keyFile)
	if err != nil {
		return nil, err
	}
	transport, ok := http.DefaultTransport.(*http.Transport)
	var roundTripper http.RoundTripper
	if ok {
		cloned := transport.Clone()
		// Do not send a bearer token through an environment-configured proxy.
		cloned.Proxy = nil
		roundTripper = cloned
	} else {
		roundTripper = &http.Transport{Proxy: nil}
	}
	httpClient := &http.Client{
		Timeout:   timeout,
		Transport: roundTripper,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errors.New("assistant endpoint redirects are not allowed")
		},
	}
	return &Client{
		endpoint:      parsed,
		endpointLabel: label,
		model:         modelName,
		apiKey:        key,
		timeout:       timeout,
		httpClient:    httpClient,
	}, nil
}

func parseEndpoint(raw string) (*url.URL, string, error) {
	if raw == "" {
		return nil, "", errors.New("assistant endpoint is empty")
	}
	if strings.TrimSpace(raw) != raw {
		return nil, "", errors.New("assistant endpoint has leading or trailing whitespace")
	}
	if !utf8.ValidString(raw) {
		return nil, "", errors.New("assistant endpoint is not valid UTF-8")
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f {
			return nil, "", errors.New("assistant endpoint contains whitespace or a control character")
		}
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, "", fmt.Errorf("assistant endpoint is not a valid URL: %v", err)
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return nil, "", errors.New("assistant endpoint must be an absolute http or https URL")
	}
	if parsed.Opaque != "" || parsed.Host == "" || parsed.Hostname() == "" {
		return nil, "", errors.New("assistant endpoint must include a host and a hierarchical path")
	}
	if parsed.User != nil {
		return nil, "", errors.New("assistant endpoint must not contain embedded credentials")
	}
	if parsed.Fragment != "" {
		return nil, "", errors.New("assistant endpoint must not contain a fragment")
	}
	if parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
		return nil, "", errors.New("assistant endpoint must use https unless the host is loopback")
	}
	// The label omits userinfo (already rejected) and query so an API version or
	// token in a query string is not copied into logs.
	labelURL := *parsed
	labelURL.RawQuery = ""
	labelURL.Fragment = ""
	return parsed, labelURL.String(), nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateModelName(name string) error {
	if name == "" {
		return errors.New("assistant model name is empty")
	}
	if strings.TrimSpace(name) != name {
		return errors.New("assistant model name has leading or trailing whitespace")
	}
	if !utf8.ValidString(name) {
		return errors.New("assistant model name is not valid UTF-8")
	}
	if len([]rune(name)) > 200 {
		return errors.New("assistant model name is longer than 200 characters")
	}
	for _, r := range name {
		if r == 0 || unicode.IsControl(r) {
			return errors.New("assistant model name contains a control character")
		}
	}
	return nil
}

func readAPIKeyFile(path string) (string, error) {
	if path == "" {
		return "", errors.New("assistant API key file path is empty")
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("read assistant API key file %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("assistant API key file %q is not a regular file", path)
	}
	if info.Size() > maxKeyFileBytes {
		return "", fmt.Errorf("assistant API key file %q is larger than the %d-byte limit", path, maxKeyFileBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read assistant API key file %q: %w", path, err)
	}
	if len(data) > maxKeyFileBytes {
		return "", fmt.Errorf("assistant API key file %q is larger than the %d-byte limit", path, maxKeyFileBytes)
	}
	key := strings.TrimSpace(string(data))
	if key == "" {
		return "", errors.New("assistant API key file is empty")
	}
	if !utf8.ValidString(key) {
		return "", errors.New("assistant API key is not valid UTF-8")
	}
	for _, r := range key {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("assistant API key must be a single line without control characters")
		}
	}
	return key, nil
}

// EndpointLabel returns the endpoint with query and fragment removed, safe
// for the action log.
func (c *Client) EndpointLabel() string {
	if c == nil {
		return ""
	}
	return c.endpointLabel
}

// Model returns the configured model name.
func (c *Client) Model() string {
	if c == nil {
		return ""
	}
	return c.model
}

type chatRequest struct {
	Model    string    `json:"model"`
	Messages []Message `json:"messages"`
}

type chatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
}

// Chat sends messages to the configured chat-completions endpoint and returns
// the first choice's message content. The request carries the bearer key only
// in the Authorization header; errors never include the key. Response bodies
// are bounded, redirects are refused and context cancellation/deadline are
// propagated.
func (c *Client) Chat(ctx context.Context, messages []Message) (content string, err error) {
	defer func() {
		if c == nil || c.apiKey == "" {
			return
		}
		if err != nil && strings.Contains(err.Error(), c.apiKey) {
			err = errors.New(strings.ReplaceAll(err.Error(), c.apiKey, "[REDACTED]"))
		}
		if strings.Contains(content, c.apiKey) {
			content = strings.ReplaceAll(content, c.apiKey, "[REDACTED]")
		}
	}()
	if c == nil || c.endpoint == nil {
		return "", errors.New("assistant client is not configured")
	}
	payload := chatRequest{Model: c.model, Messages: append([]Message(nil), messages...)}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode assistant request: %w", err)
	}
	if len(body) > maxRequestBytes {
		return "", fmt.Errorf("assistant request is larger than the %d-byte limit", maxRequestBytes)
	}
	reqCtx := ctx
	var cancel context.CancelFunc
	if c.timeout > 0 {
		reqCtx, cancel = context.WithTimeout(ctx, c.timeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("build assistant request: %v", requestErrorDetail(err))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(reqCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			return "", fmt.Errorf("assistant API request timed out after %s", c.timeout)
		}
		if ctx.Err() != nil {
			return "", fmt.Errorf("assistant API request canceled: %w", ctx.Err())
		}
		return "", fmt.Errorf("assistant API request failed: %v", requestErrorDetail(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes+1))
	if err != nil {
		if errors.Is(reqCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			return "", fmt.Errorf("assistant API request timed out after %s", c.timeout)
		}
		return "", fmt.Errorf("read assistant API response: %v", requestErrorDetail(err))
	}
	if len(raw) > maxResponseBodyBytes {
		return "", fmt.Errorf("assistant API response is larger than the %d-byte limit", maxResponseBodyBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("assistant API returned HTTP %d%s", resp.StatusCode, responseErrorDetail(raw))
	}
	var parsed chatResponse
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&parsed); err != nil {
		return "", fmt.Errorf("parse assistant API response: %v", err)
	}
	if err := ensureEOF(dec); err != nil {
		return "", fmt.Errorf("parse assistant API response: %v", err)
	}
	if len(parsed.Choices) == 0 {
		return "", errors.New("assistant API response contained no choices")
	}
	content = parsed.Choices[0].Message.Content
	if content == "" {
		return "", errors.New("assistant API response contained empty message content")
	}
	if !utf8.ValidString(content) {
		return "", errors.New("assistant API response content is not valid UTF-8")
	}
	if len(content) > maxModelContentBytes {
		return "", fmt.Errorf("assistant API response content is larger than the %d-byte limit", maxModelContentBytes)
	}
	return content, nil
}

func requestErrorDetail(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return urlErr.Err
	}
	return err
}

func responseErrorDetail(raw []byte) string {
	var parsed struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	message := ""
	if json.Unmarshal(raw, &parsed) == nil {
		message = parsed.Error.Message
	}
	if message == "" {
		message = string(raw)
	}
	message = strings.TrimSpace(strings.ToValidUTF8(message, "\uFFFD"))
	message = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, message)
	message, _ = redact.String(message)
	if len(message) > maxErrorMessageBytes {
		message = strings.ToValidUTF8(message[:maxErrorMessageBytes], "\uFFFD") + "..."
	}
	if message == "" {
		return ""
	}
	return ": " + message
}
