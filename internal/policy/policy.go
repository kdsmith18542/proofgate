// Package policy implements ProofGate's declarative triage gate (PG-202/FR-07).
//
// A policy maps each of the four known verdicts to one of three routing actions:
//
//   - triage: the report may enter human triage (for example a reproduced report);
//   - follow_up: ask the reporter for better evidence, with a non-accusatory
//     message, and route to a follow-up state;
//   - manual_review: route to a human reviewer without a reporter follow-up.
//
// Every known verdict must be mapped exactly once (one rule per verdict). The
// YAML is decoded strictly: unknown fields, unknown verdict keys, unknown
// actions, missing rules and malformed label/message values are errors. This is
// fail-closed behavior: an invalid or ambiguous policy never routes a report to
// triage. Evaluate/Decide also refuses an unrecognized verdict rather than
// guessing.
//
// A policy never closes reports, accuses reporters or labels a report "false".
// Follow-up messages should be factual and non-accusatory; they are generated
// from the operator's policy file and posted only when a caller explicitly
// enables policy routing.
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"proofgate/internal/model"
)

// Version is the only policy schema version currently understood.
const Version = 1

// Routing actions.
const (
	ActionTriage       = "triage"
	ActionFollowUp     = "follow_up"
	ActionManualReview = "manual_review"
)

// Rule is one verdict's routing action and optional follow-up message.
type Rule struct {
	Action  string
	Message string
}

// Policy is a validated, normalized policy. Labels maps an action to the
// repository labels applied for that action; Rules maps each verdict to its
// rule. A Policy is treated as immutable after loading.
type Policy struct {
	Version int
	Labels  map[string][]string
	Rules   map[string]Rule
}

// Decision is the deterministic routing result for one verdict.
type Decision struct {
	Verdict string   `json:"verdict"`
	Action  string   `json:"action"`
	Labels  []string `json:"labels"`
	Message string   `json:"message"`
}

// raw structs exist only to enforce a strict YAML shape. Unknown fields
// (including unknown verdict keys under rules and unknown label actions) are
// rejected by KnownFields(true).
type rawPolicy struct {
	Version int        `yaml:"version"`
	Labels  rawLabels  `yaml:"labels"`
	Rules   rawRuleSet `yaml:"rules"`
}

type rawLabels struct {
	Triage       []string `yaml:"triage"`
	FollowUp     []string `yaml:"follow_up"`
	ManualReview []string `yaml:"manual_review"`
}

type rawRuleSet struct {
	Reproduced       *rawRule `yaml:"reproduced"`
	NeedsInformation *rawRule `yaml:"needs_information"`
	NotReproduced    *rawRule `yaml:"not_reproduced"`
	Inconclusive     *rawRule `yaml:"inconclusive"`
}

type rawRule struct {
	Action  string `yaml:"action"`
	Message string `yaml:"message"`
}

// Parse decodes and validates a single YAML policy document. It is strict:
// unknown fields and unknown verdict keys are errors, empty input is an error,
// and multiple YAML documents are rejected.
func Parse(data []byte) (*Policy, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("policy is empty")
	}
	var raw rawPolicy
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	var extra yaml.Node
	switch err := dec.Decode(&extra); {
	case err == nil:
		return nil, errors.New("parse policy: multiple YAML documents are not allowed")
	case !errors.Is(err, io.EOF):
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	return normalize(raw)
}

// LoadFile reads and validates a policy file.
func LoadFile(path string) (*Policy, error) {
	if path == "" {
		return nil, errors.New("policy path is empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy %q: %w", path, err)
	}
	p, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("policy %q: %w", path, err)
	}
	return p, nil
}

func normalize(raw rawPolicy) (*Policy, error) {
	if raw.Version != Version {
		return nil, fmt.Errorf("unsupported policy version %d (want %d)", raw.Version, Version)
	}
	p := &Policy{
		Version: raw.Version,
		Labels:  map[string][]string{},
		Rules:   map[string]Rule{},
	}
	labelInputs := []struct {
		action string
		values []string
	}{
		{ActionTriage, raw.Labels.Triage},
		{ActionFollowUp, raw.Labels.FollowUp},
		{ActionManualReview, raw.Labels.ManualReview},
	}
	seenLabels := map[string]string{}
	for _, input := range labelInputs {
		labels := make([]string, 0, len(input.values))
		for i, value := range input.values {
			label := strings.TrimSpace(value)
			if err := validateLabel(label); err != nil {
				return nil, fmt.Errorf("labels.%s[%d]: %w", input.action, i, err)
			}
			if previous, dup := seenLabels[label]; dup {
				return nil, fmt.Errorf("labels.%s[%d]: label %q is also used for %s", input.action, i, label, previous)
			}
			seenLabels[label] = input.action
			labels = append(labels, label)
		}
		p.Labels[input.action] = labels
	}

	ruleInputs := []struct {
		verdict string
		rule    *rawRule
	}{
		{model.VerdictReproduced, raw.Rules.Reproduced},
		{model.VerdictNeedsInformation, raw.Rules.NeedsInformation},
		{model.VerdictNotReproduced, raw.Rules.NotReproduced},
		{model.VerdictInconclusive, raw.Rules.Inconclusive},
	}
	for _, input := range ruleInputs {
		if input.rule == nil {
			return nil, fmt.Errorf("rules.%s is required; every verdict must be routed explicitly", input.verdict)
		}
		action := strings.TrimSpace(input.rule.Action)
		switch action {
		case ActionTriage, ActionFollowUp, ActionManualReview:
		default:
			return nil, fmt.Errorf("rules.%s.action %q is not supported (want %q, %q or %q)", input.verdict, input.rule.Action, ActionTriage, ActionFollowUp, ActionManualReview)
		}
		message := strings.TrimSpace(input.rule.Message)
		if !utf8.ValidString(message) {
			return nil, fmt.Errorf("rules.%s.message is not valid UTF-8", input.verdict)
		}
		if strings.ContainsRune(message, 0) {
			return nil, fmt.Errorf("rules.%s.message contains a NUL byte", input.verdict)
		}
		if action == ActionFollowUp {
			if message == "" {
				return nil, fmt.Errorf("rules.%s.message is required for a follow_up action", input.verdict)
			}
		} else if message != "" {
			return nil, fmt.Errorf("rules.%s.message is only supported for a follow_up action", input.verdict)
		}
		// Every action that a rule uses must have at least one label so the
		// routing decision actually changes repository state.
		if len(p.Labels[action]) == 0 {
			return nil, fmt.Errorf("rules.%s routes to %q but labels.%s is empty; configure at least one label", input.verdict, action, action)
		}
		p.Rules[input.verdict] = Rule{Action: action, Message: message}
	}
	return p, nil
}

func validateLabel(label string) error {
	if label == "" {
		return errors.New("label must not be empty")
	}
	if !utf8.ValidString(label) {
		return errors.New("label is not valid UTF-8")
	}
	if len([]rune(label)) > 50 {
		return errors.New("label must be at most 50 characters")
	}
	for _, r := range label {
		if r == 0 || r == '\r' || r == '\n' || r == '\t' {
			return errors.New("label must not contain control characters or newlines")
		}
	}
	return nil
}

// KnownVerdict reports whether v is one of the four verdicts this build
// understands.
func KnownVerdict(v string) bool {
	switch v {
	case model.VerdictReproduced, model.VerdictNeedsInformation, model.VerdictNotReproduced, model.VerdictInconclusive:
		return true
	default:
		return false
	}
}

// Decide returns the routing decision for verdict. An unknown verdict is an
// error (fail closed); there is no default-to-triage fallback. The returned
// Labels slice is a copy and may be modified by the caller.
func (p *Policy) Decide(verdict string) (Decision, error) {
	if p == nil {
		return Decision{}, errors.New("policy is nil")
	}
	if !KnownVerdict(verdict) {
		return Decision{}, fmt.Errorf("unknown verdict %q; refusing to route (fail closed)", verdict)
	}
	rule, ok := p.Rules[verdict]
	if !ok {
		return Decision{}, fmt.Errorf("policy has no rule for verdict %q; refusing to route (fail closed)", verdict)
	}
	action := rule.Action
	if action != ActionTriage && action != ActionFollowUp && action != ActionManualReview {
		return Decision{}, fmt.Errorf("policy has unsupported action %q for verdict %q; refusing to route (fail closed)", action, verdict)
	}
	labels := append([]string(nil), p.Labels[action]...)
	if labels == nil {
		labels = []string{}
	}
	return Decision{
		Verdict: verdict,
		Action:  action,
		Labels:  labels,
		Message: rule.Message,
	}, nil
}

// Default returns the built-in conservative policy used when no policy file is
// supplied to the policy CLI. It is also shipped as examples/policy.yml.
//
// Reproduced reports are routed to triage. Reports with missing information or
// no observed signal receive a factual, non-accusatory follow-up request.
// Inconclusive runs go to manual review rather than being treated as evidence
// against the report.
func Default() *Policy {
	return &Policy{
		Version: Version,
		Labels: map[string][]string{
			ActionTriage:       {"proofgate:triaged"},
			ActionFollowUp:     {"proofgate:needs-evidence"},
			ActionManualReview: {"proofgate:inconclusive"},
		},
		Rules: map[string]Rule{
			model.VerdictReproduced: {Action: ActionTriage},
			model.VerdictNeedsInformation: {
				Action:  ActionFollowUp,
				Message: defaultNeedsInformationMessage,
			},
			model.VerdictNotReproduced: {
				Action:  ActionFollowUp,
				Message: defaultNotReproducedMessage,
			},
			model.VerdictInconclusive: {Action: ActionManualReview},
		},
	}
}

const defaultNeedsInformationMessage = `ProofGate could not verify this report yet because required information was missing. This is not a finding that the report is false.

To help with verification, please add:
- a minimal runnable reproducer command or test, with the expected vulnerable exit code;
- the affected repository, base commit and candidate patch commit, if available;
- the digest-pinned container image that provides the runtime.

A maintainer will review once the evidence is available.`

const defaultNotReproducedMessage = `ProofGate did not observe the claimed vulnerable signal under the recorded conditions. This does not mean the report is false; it means this reproducer did not demonstrate the behavior as run.

If you can, please add or clarify:
- a minimal reproducer command with the expected vulnerable exit code;
- exact steps, inputs and any required build or setup details;
- logs or output showing the claimed signal.

A maintainer will review any updated evidence.`
