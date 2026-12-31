package assist

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParsePolicyDefaultsAndExplicitValues(t *testing.T) {
	p, err := ParsePolicy([]byte(`
version: 1
enabled: true
allow_report_sources: [manual, issue]
allow_repositories:
  - github.com/example/demo
  - example.invalid/other/repo
`))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	if p.Version != 1 || !p.Enabled || len(p.AllowReportSources) != 2 || len(p.AllowRepositories) != 2 {
		t.Fatalf("policy = %+v", p)
	}
	if p.MaxSteps != DefaultMaxSteps || p.RequestTimeout != time.Duration(DefaultRequestTimeoutSeconds)*time.Second {
		t.Fatalf("defaults = max_steps %d timeout %v", p.MaxSteps, p.RequestTimeout)
	}
	if err := p.Authorize("manual", "github.com/example/demo"); err != nil {
		t.Fatalf("Authorize allowed: %v", err)
	}
	if err := p.Authorize("scanner", "github.com/example/demo"); err == nil || !strings.Contains(err.Error(), "report source") {
		t.Fatalf("Authorize source error = %v", err)
	}
	if err := p.Authorize("manual", "github.com/example/other"); err == nil || !strings.Contains(err.Error(), "repository") {
		t.Fatalf("Authorize repo error = %v", err)
	}

	p, err = ParsePolicy([]byte(`
version: 1
enabled: true
allow_report_sources: [manual]
allow_repositories: [example.invalid/demo]
max_steps: 10
request_timeout_seconds: 300
`))
	if err != nil {
		t.Fatalf("ParsePolicy explicit: %v", err)
	}
	if p.MaxSteps != 10 || p.RequestTimeout != 300*time.Second {
		t.Fatalf("explicit limits = %+v", p)
	}
}

func TestParsePolicyRejectsInvalidInputs(t *testing.T) {
	cases := map[string]string{
		"empty":                 "",
		"unknown field":         "version: 1\nenabled: true\nallow_report_sources: [manual]\nallow_repositories: [a/b]\nallow_network: true\n",
		"version":               "version: 2\nenabled: true\nallow_report_sources: [manual]\nallow_repositories: [a/b]\n",
		"disabled omitted":      "version: 1\nallow_report_sources: [manual]\nallow_repositories: [a/b]\n",
		"disabled false":        "version: 1\nenabled: false\nallow_report_sources: [manual]\nallow_repositories: [a/b]\n",
		"no sources":            "version: 1\nenabled: true\nallow_report_sources: []\nallow_repositories: [a/b]\n",
		"missing sources":       "version: 1\nenabled: true\nallow_repositories: [a/b]\n",
		"unknown source":        "version: 1\nenabled: true\nallow_report_sources: [email]\nallow_repositories: [a/b]\n",
		"source whitespace":     "version: 1\nenabled: true\nallow_report_sources: [\" manual\"]\nallow_repositories: [a/b]\n",
		"duplicate source":      "version: 1\nenabled: true\nallow_report_sources: [manual, manual]\nallow_repositories: [a/b]\n",
		"no repositories":       "version: 1\nenabled: true\nallow_report_sources: [manual]\nallow_repositories: []\n",
		"missing repositories":  "version: 1\nenabled: true\nallow_report_sources: [manual]\n",
		"empty repository":      "version: 1\nenabled: true\nallow_report_sources: [manual]\nallow_repositories: [\"\"]\n",
		"repository whitespace": "version: 1\nenabled: true\nallow_report_sources: [manual]\nallow_repositories: [\"a b\"]\n",
		"duplicate repository":  "version: 1\nenabled: true\nallow_report_sources: [manual]\nallow_repositories: [a/b, a/b]\n",
		"max steps zero":        "version: 1\nenabled: true\nallow_report_sources: [manual]\nallow_repositories: [a/b]\nmax_steps: 0\n",
		"max steps high":        "version: 1\nenabled: true\nallow_report_sources: [manual]\nallow_repositories: [a/b]\nmax_steps: 11\n",
		"timeout zero":          "version: 1\nenabled: true\nallow_report_sources: [manual]\nallow_repositories: [a/b]\nrequest_timeout_seconds: 0\n",
		"timeout high":          "version: 1\nenabled: true\nallow_report_sources: [manual]\nallow_repositories: [a/b]\nrequest_timeout_seconds: 301\n",
		"multiple documents":    "version: 1\nenabled: true\nallow_report_sources: [manual]\nallow_repositories: [a/b]\n---\nversion: 1\n",
		"malformed yaml":        "version: [\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			if p, err := ParsePolicy([]byte(content)); err == nil {
				t.Fatalf("ParsePolicy accepted %+v", p)
			}
		})
	}
	var nilPolicy *Policy
	if err := nilPolicy.Authorize("manual", "a/b"); err == nil {
		t.Fatal("nil policy authorized")
	}
}

func TestLoadPolicyFileAndExample(t *testing.T) {
	p, err := LoadPolicyFile(filepath.Join("..", "..", "examples", "assist-policy.yml"))
	if err != nil {
		t.Fatalf("LoadPolicyFile example: %v", err)
	}
	if err := p.Authorize("manual", "example.invalid/proofgate-demo"); err != nil {
		t.Fatalf("example policy Authorize: %v", err)
	}

	dir := t.TempDir()
	valid := filepath.Join(dir, "assist-policy.yml")
	if err := os.WriteFile(valid, []byte("version: 1\nenabled: true\nallow_report_sources: [manual]\nallow_repositories: [a/b]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicyFile(valid); err != nil {
		t.Fatalf("LoadPolicyFile valid: %v", err)
	}
	if _, err := LoadPolicyFile(filepath.Join(dir, "missing.yml")); err == nil {
		t.Fatal("missing policy file should fail")
	}
	if _, err := LoadPolicyFile(dir); err == nil {
		t.Fatal("directory policy path should fail")
	}
	if _, err := LoadPolicyFile(""); err == nil {
		t.Fatal("empty policy path should fail")
	}
	big := filepath.Join(dir, "big.yml")
	if err := os.WriteFile(big, make([]byte, maxPolicyBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicyFile(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("oversize policy error = %v", err)
	}
}
