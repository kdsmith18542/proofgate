package redact

import (
	"strings"
	"testing"
)

func TestLogRedactsRecognisedSecretPatterns(t *testing.T) {
	cases := []struct {
		name   string
		input  string
		secret string
		keep   string
	}{
		{
			name:   "complete PEM private key",
			input:  "before\n-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkq\n-----END PRIVATE KEY-----\nafter",
			secret: "MIIBVQIBADANBgkq",
			keep:   "before",
		},
		{
			name:   "unclosed PEM private key",
			input:  "start -----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=",
			secret: "b3BlbnNzaC1rZXk=",
			keep:   "start",
		},
		{
			name:   "URL userinfo",
			input:  "fetch https://user:password@example.invalid/repo.git failed",
			secret: "password",
			keep:   "https://",
		},
		{
			name:   "Slack webhook URL",
			input:  "post https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
			secret: "XXXXXXXXXXXXXXXXXXXXXXXX",
			keep:   "post",
		},
		{
			name:   "Discord webhook URL",
			input:  "post https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnop",
			secret: "abcdefghijklmnop",
			keep:   "post",
		},
		{
			name:   "Slack webhook URL after concatenated prefix",
			input:  "prefixhttps://hooks.slack.com/services/T00000000/B00000000/YYYYYYYYYYYYYYYYYYYYYYYY",
			secret: "YYYYYYYYYYYYYYYYYYYYYYYY",
			keep:   "prefix",
		},
		{
			name:   "Discord webhook URL after concatenated prefix",
			input:  "prefixhttps://discordapp.com/api/webhooks/123456789012345678/qrstuvwxyz012345",
			secret: "qrstuvwxyz012345",
			keep:   "prefix",
		},
		{
			name:   "Authorization header",
			input:  "Authorization: Basic dXNlcjpwYXNz\nnext",
			secret: "dXNlcjpwYXNz",
			keep:   "Authorization:",
		},
		{
			name:   "Proxy-Authorization header",
			input:  "Proxy-Authorization: token abc\nnext",
			secret: "abc",
			keep:   "Proxy-Authorization:",
		},
		{
			name:   "Bearer token",
			input:  "using Bearer abc.def.ghi for call",
			secret: "abc.def.ghi",
			keep:   "using",
		},
		{
			name:   "GitHub token",
			input:  "token ghp_aaaaaaaaaaaaaaaaaaaa",
			secret: "ghp_aaaaaaaaaaaaaaaaaaaa",
			keep:   "token",
		},
		{
			name:   "GitLab token",
			input:  "glpat-abcdefghijklmnop",
			secret: "glpat-abcdefghijklmnop",
		},
		{
			name:   "Slack API token",
			input:  "xoxb-1234567890-abcdef",
			secret: "xoxb-1234567890-abcdef",
		},
		{
			name:   "Stripe key",
			input:  "sk_live_abcdefgh12345678",
			secret: "sk_live_abcdefgh12345678",
		},
		{
			name:   "Google API key",
			input:  "AIzaSyA1234567890abcdefghij",
			secret: "AIzaSyA1234567890abcdefghij",
		},
		{
			name:   "npm token",
			input:  "npm_abcdefghijklmnop1234",
			secret: "npm_abcdefghijklmnop1234",
		},
		{
			name:   "PyPI token",
			input:  "pypi-AbCdEfGhIjKlMnOpQrSt1234",
			secret: "pypi-AbCdEfGhIjKlMnOpQrSt1234",
		},
		{
			name:   "SendGrid key",
			input:  "SG.abcdefghijklmnopqrstuv.ABCDEFGHIJKLMNOPQRSTUV",
			secret: "SG.abcdefghijklmnopqrstuv.ABCDEFGHIJKLMNOPQRSTUV",
		},
		{
			name:   "JWT",
			input:  "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123",
			secret: "eyJhbGciOiJIUzI1NiJ9",
		},
		{
			name:   "AWS access key",
			input:  "AKIAABCDEFGHIJKLMNOP",
			secret: "AKIAABCDEFGHIJKLMNOP",
		},
		{
			name:   "assignment account_key",
			input:  "account_key=my-secret-value",
			secret: "my-secret-value",
			keep:   "account_key=",
		},
		{
			name:   "quoted client_secret",
			input:  `{"client_secret": "very secret value"}`,
			secret: "very secret value",
			keep:   "client_secret",
		},
		{
			name:   "connection string",
			input:  "connection_string: Server=db;Password=abc",
			secret: "Server=db",
			keep:   "connection_string:",
		},
		{
			name:   "dsn",
			input:  "dsn: user:pass@host/db",
			secret: "user:pass@host/db",
		},
		{
			name:   "signature query parameter",
			input:  "https://example.invalid/asset?signature=abcdef123456&other=1",
			secret: "abcdef123456",
			keep:   "other=1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, changed := Log([]byte(tc.input))
			if !changed {
				t.Fatalf("Log(%q) reported no change", tc.input)
			}
			got := string(out)
			if strings.Contains(got, tc.secret) {
				t.Fatalf("output still contains secret %q: %q", tc.secret, got)
			}
			if !strings.Contains(got, Placeholder) {
				t.Fatalf("output missing placeholder: %q", got)
			}
			if tc.keep != "" && !strings.Contains(got, tc.keep) {
				t.Fatalf("output lost context %q: %q", tc.keep, got)
			}
			again, changedAgain := Log(out)
			if changedAgain || string(again) != got {
				t.Fatalf("not idempotent: first=%q second=%q changed=%v", got, again, changedAgain)
			}
		})
	}
}

func TestLogLeavesOrdinaryTextUnchanged(t *testing.T) {
	inputs := []string{
		"",
		"build completed successfully\n",
		"password policy updated by maintainer\n",
		"authorization is required for this endpoint\n",
		"tokenizer initialized\n",
		"https://example.invalid/path?page=2\n",
		"AKIA1234 is too short\n",
		"sk_live_short\n",
		"eyJhbGciOiJIUzI1NiJ9.onlytwo\n",
		"signature: ok\n", // still redacted? "signature" key with colon -> wait this should be redacted by signature key!
	}
	// "signature: ok" is an assignment with a sensitive key name and is
	// intentionally redacted; remove it from the unchanged list.
	inputs = inputs[:len(inputs)-1]
	for _, input := range inputs {
		out, changed := Log([]byte(input))
		if changed || string(out) != input {
			t.Errorf("Log(%q) = %q changed=%v, want unchanged", input, out, changed)
		}
	}
	if out, changed := String("apikey=abc123"); !changed || strings.Contains(out, "abc123") || !strings.Contains(out, Placeholder) {
		t.Fatalf("String = %q changed=%v", out, changed)
	}
}
