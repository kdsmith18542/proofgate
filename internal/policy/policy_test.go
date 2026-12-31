package policy

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"proofgate/internal/model"
)

func TestShippedExamplePolicyMatchesDefault(t *testing.T) {
	p, err := LoadFile(filepath.Join("..", "..", "examples", "policy.yml"))
	if err != nil {
		t.Fatalf("LoadFile(examples/policy.yml): %v", err)
	}
	if !reflect.DeepEqual(p, Default()) {
		t.Fatalf("examples/policy.yml is out of date with policy.Default():\nexample: %#v\ndefault: %#v", p, Default())
	}
}

func TestDefaultDecisions(t *testing.T) {
	p := Default()
	tests := []struct {
		verdict string
		action  string
		label   string
		message bool
	}{
		{model.VerdictReproduced, ActionTriage, "proofgate:triaged", false},
		{model.VerdictNeedsInformation, ActionFollowUp, "proofgate:needs-evidence", true},
		{model.VerdictNotReproduced, ActionFollowUp, "proofgate:needs-evidence", true},
		{model.VerdictInconclusive, ActionManualReview, "proofgate:inconclusive", false},
	}
	for _, tc := range tests {
		t.Run(tc.verdict, func(t *testing.T) {
			d, err := p.Decide(tc.verdict)
			if err != nil {
				t.Fatalf("Decide: %v", err)
			}
			if d.Verdict != tc.verdict || d.Action != tc.action {
				t.Fatalf("decision = %+v", d)
			}
			if len(d.Labels) != 1 || d.Labels[0] != tc.label {
				t.Fatalf("labels = %v, want [%s]", d.Labels, tc.label)
			}
			if (d.Message != "") != tc.message {
				t.Fatalf("message presence = %v, want %v", d.Message != "", tc.message)
			}
		})
	}
}

func TestFollowUpMessagesAreNonAccusatory(t *testing.T) {
	p := Default()
	for _, verdict := range []string{model.VerdictNeedsInformation, model.VerdictNotReproduced} {
		d, err := p.Decide(verdict)
		if err != nil {
			t.Fatal(err)
		}
		msg := strings.ToLower(d.Message)
		if verdict == model.VerdictNeedsInformation && !strings.Contains(msg, "not a finding that the report is false") {
			t.Errorf("needs_information message lacks scope disclaimer: %q", d.Message)
		}
		if verdict == model.VerdictNotReproduced && !strings.Contains(msg, "does not mean the report is false") {
			t.Errorf("not_reproduced message lacks scope disclaimer: %q", d.Message)
		}
		if !strings.Contains(msg, "please add") {
			t.Errorf("%s message should request the missing evidence: %q", verdict, d.Message)
		}
		for _, forbidden := range []string{"spam", "fraud", "abusive", "bad faith", "invalid report", "automatically close", "auto-close", "banned"} {
			if strings.Contains(msg, forbidden) {
				t.Errorf("%s message contains accusatory/forbidden phrase %q", verdict, forbidden)
			}
		}
		// The only allowed occurrence of "false" is the explicit scope disclaimer.
		if strings.Count(msg, "false") != 1 {
			t.Errorf("%s message should mention 'false' only in its disclaimer: %q", verdict, d.Message)
		}
	}
}

func TestUnknownVerdictFailsClosed(t *testing.T) {
	for _, verdict := range []string{"", "maybe", "REPRODUCED", "reproduced ", "unknown"} {
		if _, err := Default().Decide(verdict); err == nil {
			t.Errorf("Decide(%q) succeeded; want fail-closed error", verdict)
		}
	}
	var p *Policy
	if _, err := p.Decide(model.VerdictReproduced); err == nil {
		t.Fatal("nil policy should fail closed")
	}
}

func TestDecideReturnsLabelCopy(t *testing.T) {
	p := Default()
	d, err := p.Decide(model.VerdictReproduced)
	if err != nil {
		t.Fatal(err)
	}
	d.Labels[0] = "mutated"
	d2, _ := p.Decide(model.VerdictReproduced)
	if d2.Labels[0] != "proofgate:triaged" {
		t.Fatal("caller mutation changed policy labels")
	}
}

func TestCustomPolicyRoutesVerdicts(t *testing.T) {
	yaml := `version: 1
labels:
  triage: [custom:triage]
  follow_up: [custom:follow-up]
  manual_review: [custom:review]
rules:
  reproduced:
    action: follow_up
    message: "Please add a minimal reproducer so this can be examined."
  needs_information:
    action: triage
  not_reproduced:
    action: manual_review
  inconclusive:
    action: follow_up
    message: "The run did not complete consistently; please add the logs."
`
	p, err := Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	cases := map[string]struct {
		action string
		label  string
	}{
		model.VerdictReproduced:       {ActionFollowUp, "custom:follow-up"},
		model.VerdictNeedsInformation: {ActionTriage, "custom:triage"},
		model.VerdictNotReproduced:    {ActionManualReview, "custom:review"},
		model.VerdictInconclusive:     {ActionFollowUp, "custom:follow-up"},
	}
	for verdict, want := range cases {
		d, err := p.Decide(verdict)
		if err != nil {
			t.Fatalf("Decide(%s): %v", verdict, err)
		}
		if d.Action != want.action || len(d.Labels) != 1 || d.Labels[0] != want.label {
			t.Errorf("Decide(%s) = %+v", verdict, d)
		}
	}
}

func TestParseRejectsInvalidPolicies(t *testing.T) {
	base := `version: 1
labels:
  triage: [proofgate:triaged]
  follow_up: [proofgate:needs-evidence]
  manual_review: [proofgate:inconclusive]
rules:
  reproduced: {action: triage}
  needs_information: {action: follow_up, message: "Please add evidence."}
  not_reproduced: {action: follow_up, message: "Please add evidence."}
  inconclusive: {action: manual_review}
`
	if _, err := Parse([]byte(base)); err != nil {
		t.Fatalf("base policy invalid: %v", err)
	}
	cases := map[string]string{
		"empty":                          "",
		"bad version":                    strings.Replace(base, "version: 1", "version: 2", 1),
		"missing version":                strings.Replace(base, "version: 1\n", "", 1),
		"unknown root field":             base + "extra: true\n",
		"unknown label key":              strings.Replace(base, "manual_review: [proofgate:inconclusive]", "manual_review: [proofgate:inconclusive]\n  ignored: [x]", 1),
		"unknown verdict":                strings.Replace(base, "inconclusive: {action: manual_review}", "inconclusive: {action: manual_review}\n  invented: {action: triage}", 1),
		"missing rule":                   strings.Replace(base, "  inconclusive: {action: manual_review}\n", "", 1),
		"unknown action":                 strings.Replace(base, "reproduced: {action: triage}", "reproduced: {action: auto_close}", 1),
		"missing follow-up message":      strings.Replace(base, `needs_information: {action: follow_up, message: "Please add evidence."}`, "needs_information: {action: follow_up}", 1),
		"message on triage":              strings.Replace(base, "reproduced: {action: triage}", `reproduced: {action: triage, message: "unused"}`, 1),
		"triage has no labels":           strings.Replace(base, "  triage: [proofgate:triaged]", "  triage: []", 1),
		"duplicate labels":               strings.Replace(base, "  follow_up: [proofgate:needs-evidence]", "  follow_up: [proofgate:triaged]", 1),
		"empty label":                    strings.Replace(base, "  triage: [proofgate:triaged]", `  triage: ["  "]`, 1),
		"empty label item":               strings.Replace(base, "  triage: [proofgate:triaged]", `  triage: [""]`, 1),
		"long label":                     strings.Replace(base, "  triage: [proofgate:triaged]", "  triage: ["+strings.Repeat("x", 51)+"]", 1),
		"label newline":                  strings.Replace(base, "  triage: [proofgate:triaged]", `  triage: ["bad\nlabel"]`, 1),
		"multiple documents":             base + "---\nversion: 1\n",
		"malformed yaml":                 "version: [\n",
		"follow-up message control char": strings.Replace(base, `message: "Please add evidence."`, "message: \"Please\x00add evidence.\"", 1),
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if input == base {
				t.Fatal("test mutation did not change the policy")
			}
			if p, err := Parse([]byte(input)); err == nil {
				t.Fatalf("Parse accepted invalid policy: %#v", p)
			}
		})
	}
}

func TestKnownVerdict(t *testing.T) {
	for _, v := range []string{model.VerdictReproduced, model.VerdictNotReproduced, model.VerdictNeedsInformation, model.VerdictInconclusive} {
		if !KnownVerdict(v) {
			t.Errorf("KnownVerdict(%q) = false", v)
		}
	}
	for _, v := range []string{"", "reproduced ", "unknown", "Reproduced"} {
		if KnownVerdict(v) {
			t.Errorf("KnownVerdict(%q) = true", v)
		}
	}
}
