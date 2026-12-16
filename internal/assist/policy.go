// Package assist implements optional, explicitly opted-in agent-assisted
// completion of a missing reproduction recipe (FR-09/PG-401).
//
// The core verification path never imports or calls this package. Assistance
// is enabled only when the operator passes an explicit flag and a strict
// allowlist policy that matches the report source and repository. The
// operator supplies the model endpoint, model name and API key file; there is
// no built-in provider, default endpoint, telemetry or key.
//
// A model response is untrusted data. The assistant can only propose JSON
// actions: run one argv command in the existing hardened Docker sandbox
// (network disabled, no host secrets), propose a recipe, or stop. It never
// executes host commands, reads host files, or accesses the network itself.
// Every request/action/result is recorded in a bounded, best-effort-redacted
// action log.
package assist

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"proofgate/internal/model"
)

const (
	// PolicyVersion is the only assistant policy schema version understood.
	PolicyVersion = 1
	// DefaultMaxSteps is used when a policy omits max_steps.
	DefaultMaxSteps = 4
	// MaxStepsLimit bounds model turns per verification.
	MaxStepsLimit = 10
	// DefaultRequestTimeoutSeconds is used when a policy omits the timeout.
	DefaultRequestTimeoutSeconds = 30
	// MaxRequestTimeoutSeconds bounds one model HTTP request.
	MaxRequestTimeoutSeconds = 300
	// maxPolicyBytes bounds an assistant policy file read into memory.
	maxPolicyBytes = 1 << 20
)

type rawPolicy struct {
	Version               int      `yaml:"version"`
	Enabled               bool     `yaml:"enabled"`
	AllowReportSources    []string `yaml:"allow_report_sources"`
	AllowRepositories     []string `yaml:"allow_repositories"`
	MaxSteps              *int     `yaml:"max_steps"`
	RequestTimeoutSeconds *int     `yaml:"request_timeout_seconds"`
}

// Policy is a validated, fail-closed assistant allowlist.
type Policy struct {
	Version            int
	Enabled            bool
	AllowReportSources []string
	AllowRepositories  []string
	MaxSteps           int
	RequestTimeout     time.Duration
}

// ParsePolicy decodes and validates a single strict YAML policy document.
// Unknown fields, unknown report sources, duplicate entries, empty allowlists,
// disabled policies, out-of-range limits and multiple YAML documents are
// errors.
func ParsePolicy(data []byte) (*Policy, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("assistant policy is empty")
	}
	var raw rawPolicy
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("parse assistant policy: %w", err)
	}
	var extra yaml.Node
	switch err := dec.Decode(&extra); {
	case err == nil:
		return nil, errors.New("parse assistant policy: multiple YAML documents are not allowed")
	case !errors.Is(err, io.EOF):
		return nil, fmt.Errorf("parse assistant policy: %w", err)
	}
	return normalizePolicy(raw)
}

// LoadPolicyFile reads and validates an assistant policy file.
func LoadPolicyFile(path string) (*Policy, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("assistant policy path is empty")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read assistant policy %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("assistant policy %q is not a regular file", path)
	}
	if info.Size() > maxPolicyBytes {
		return nil, fmt.Errorf("assistant policy %q is larger than the %d-byte limit", path, maxPolicyBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read assistant policy %q: %w", path, err)
	}
	if len(data) > maxPolicyBytes {
		return nil, fmt.Errorf("assistant policy %q is larger than the %d-byte limit", path, maxPolicyBytes)
	}
	p, err := ParsePolicy(data)
	if err != nil {
		return nil, fmt.Errorf("assistant policy %q: %w", path, err)
	}
	return p, nil
}

func normalizePolicy(raw rawPolicy) (*Policy, error) {
	if raw.Version != PolicyVersion {
		return nil, fmt.Errorf("unsupported assistant policy version %d (want %d)", raw.Version, PolicyVersion)
	}
	if !raw.Enabled {
		return nil, errors.New("assistant policy is disabled; set enabled: true explicitly to allow agent-assisted completion")
	}
	sources, err := normalizeSources(raw.AllowReportSources)
	if err != nil {
		return nil, err
	}
	repos, err := normalizeRepositories(raw.AllowRepositories)
	if err != nil {
		return nil, err
	}
	maxSteps := DefaultMaxSteps
	if raw.MaxSteps != nil {
		maxSteps = *raw.MaxSteps
	}
	if maxSteps < 1 || maxSteps > MaxStepsLimit {
		return nil, fmt.Errorf("max_steps must be between 1 and %d, got %d", MaxStepsLimit, maxSteps)
	}
	timeoutSeconds := DefaultRequestTimeoutSeconds
	if raw.RequestTimeoutSeconds != nil {
		timeoutSeconds = *raw.RequestTimeoutSeconds
	}
	if timeoutSeconds < 1 || timeoutSeconds > MaxRequestTimeoutSeconds {
		return nil, fmt.Errorf("request_timeout_seconds must be between 1 and %d, got %d", MaxRequestTimeoutSeconds, timeoutSeconds)
	}
	return &Policy{
		Version:            raw.Version,
		Enabled:            true,
		AllowReportSources: sources,
		AllowRepositories:  repos,
		MaxSteps:           maxSteps,
		RequestTimeout:     time.Duration(timeoutSeconds) * time.Second,
	}, nil
}

func normalizeSources(values []string) ([]string, error) {
	if len(values) == 0 {
		return nil, errors.New("allow_report_sources must contain at least one report source")
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for i, value := range values {
		source := strings.TrimSpace(value)
		if source != value {
			return nil, fmt.Errorf("allow_report_sources[%d] has leading or trailing whitespace", i)
		}
		switch source {
		case model.SourceGitHubAdvisory, model.SourceIssue, model.SourceBugBounty,
			model.SourceScanner, model.SourceAPI, model.SourceManual:
		default:
			return nil, fmt.Errorf("allow_report_sources[%d] %q is not a supported report source", i, source)
		}
		if _, duplicate := seen[source]; duplicate {
			return nil, fmt.Errorf("allow_report_sources[%d] duplicates %q", i, source)
		}
		seen[source] = struct{}{}
		out = append(out, source)
	}
	return out, nil
}

func normalizeRepositories(values []string) ([]string, error) {
	if len(values) == 0 {
		return nil, errors.New("allow_repositories must contain at least one exact repository identifier")
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for i, value := range values {
		repo := strings.TrimSpace(value)
		if repo != value || repo == "" {
			return nil, fmt.Errorf("allow_repositories[%d] must be a non-empty exact repository identifier without outer whitespace", i)
		}
		if !utf8.ValidString(repo) {
			return nil, fmt.Errorf("allow_repositories[%d] is not valid UTF-8", i)
		}
		for _, r := range repo {
			if r == 0 || unicode.IsControl(r) || unicode.IsSpace(r) {
				return nil, fmt.Errorf("allow_repositories[%d] must not contain whitespace or control characters", i)
			}
		}
		if _, duplicate := seen[repo]; duplicate {
			return nil, fmt.Errorf("allow_repositories[%d] duplicates %q", i, repo)
		}
		seen[repo] = struct{}{}
		out = append(out, repo)
	}
	return out, nil
}

// Authorize returns nil only when p is enabled and explicitly allows both the
// normalized report source and repository identifier. Matching is exact; there
// are no wildcards or defaults.
func (p *Policy) Authorize(source, repository string) error {
	if p == nil || !p.Enabled {
		return errors.New("assistant policy is disabled")
	}
	foundSource := false
	for _, allowed := range p.AllowReportSources {
		if allowed == source {
			foundSource = true
			break
		}
	}
	if !foundSource {
		return fmt.Errorf("assistant policy does not allow report source %q", source)
	}
	foundRepo := false
	for _, allowed := range p.AllowRepositories {
		if allowed == repository {
			foundRepo = true
			break
		}
	}
	if !foundRepo {
		return fmt.Errorf("assistant policy does not allow repository %q", repository)
	}
	return nil
}
