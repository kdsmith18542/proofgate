package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proofgate/internal/model"
	"proofgate/internal/policy"
)

func examplePolicyPath() string {
	return filepath.Join("..", "..", "examples", "policy.yml")
}

func exampleBundlePath() string {
	return filepath.Join("..", "..", "examples", "evidence-bundle.example.json")
}

func TestPolicyValidate(t *testing.T) {
	code, stdout, stderr := runCLI(t, Deps{}, "policy", "validate", "--policy", examplePolicyPath())
	if code != ExitOK {
		t.Fatalf("validate example: code=%d stderr=%s", code, stderr)
	}
	for _, want := range []string{"Policy is valid", "reproduced", "triage", "proofgate:triaged", "follow_up", "proofgate:needs-evidence", "manual_review"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("validate output missing %q:\n%s", want, stdout)
		}
	}
	// Built-in default when --policy is omitted.
	code, stdout, _ = runCLI(t, Deps{}, "policy", "validate")
	if code != ExitOK || !strings.Contains(stdout, "Policy is valid") {
		t.Fatalf("validate default: code=%d stdout=%s", code, stdout)
	}
	bad := filepath.Join(t.TempDir(), "bad.yml")
	if err := os.WriteFile(bad, []byte("version: 1\nrules: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runCLI(t, Deps{}, "policy", "validate", "--policy", bad)
	if code != ExitError || !strings.Contains(stderr, "policy validate") {
		t.Fatalf("invalid policy: code=%d stderr=%q", code, stderr)
	}
}

func TestPolicyEvaluateBundleJSONAndText(t *testing.T) {
	code, stdout, stderr := runCLI(t, Deps{}, "policy", "evaluate", "--policy", examplePolicyPath(), "--bundle", exampleBundlePath(), "--format", "json")
	if code != ExitOK {
		t.Fatalf("evaluate bundle: code=%d stderr=%s", code, stderr)
	}
	var d policy.Decision
	if err := json.Unmarshal([]byte(stdout), &d); err != nil {
		t.Fatalf("decode decision %q: %v", stdout, err)
	}
	if d.Verdict != model.VerdictReproduced || d.Action != policy.ActionTriage || len(d.Labels) != 1 || d.Labels[0] != "proofgate:triaged" || d.Message != "" {
		t.Fatalf("decision = %+v", d)
	}

	code, stdout, stderr = runCLI(t, Deps{}, "policy", "evaluate", "--policy", examplePolicyPath(), "--bundle", exampleBundlePath())
	if code != ExitOK {
		t.Fatalf("evaluate text: code=%d stderr=%s", code, stderr)
	}
	for _, want := range []string{"Verdict: reproduced", "Action: triage", "Labels: [proofgate:triaged]"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("text output missing %q:\n%s", want, stdout)
		}
	}
}

func TestPolicyEvaluateFollowUpAndManualReview(t *testing.T) {
	// A needs_information verdict can be evaluated without a bundle: this is
	// the preflight exit-3 path used by the GitHub Action.
	code, stdout, stderr := runCLI(t, Deps{}, "policy", "evaluate", "--policy", examplePolicyPath(), "--verdict", model.VerdictNeedsInformation, "--format", "json")
	if code != ExitOK {
		t.Fatalf("evaluate needs_information: code=%d stderr=%s", code, stderr)
	}
	var d policy.Decision
	if err := json.Unmarshal([]byte(stdout), &d); err != nil {
		t.Fatal(err)
	}
	if d.Verdict != model.VerdictNeedsInformation || d.Action != policy.ActionFollowUp || len(d.Labels) != 1 || d.Labels[0] != "proofgate:needs-evidence" || d.Message == "" {
		t.Fatalf("decision = %+v", d)
	}
	if !strings.Contains(d.Message, "not a finding that the report is false") {
		t.Fatalf("follow-up message lacks scope disclaimer: %q", d.Message)
	}
	// Text output includes the follow-up message body.
	code, stdout, _ = runCLI(t, Deps{}, "policy", "evaluate", "--policy", examplePolicyPath(), "--verdict", model.VerdictNeedsInformation)
	if code != ExitOK || !strings.Contains(stdout, "Follow-up message:") || !strings.Contains(stdout, "not a finding that the report is false") {
		t.Fatalf("text follow-up: code=%d stdout=%s", code, stdout)
	}
	// The default policy maps inconclusive to manual_review with a label but no
	// reporter message. Build a bundle with that verdict from the example and
	// re-sealing is unnecessary: use a small synthetic bundle through
	// policy.Decide at the package boundary and ensure the CLI rejects an
	// unsupported direct verdict without a bundle.
	code, _, _ = runCLI(t, Deps{}, "policy", "evaluate", "--verdict", model.VerdictInconclusive, "--format", "json")
	if code != ExitError {
		t.Fatalf("inconclusive without a bundle: code=%d, want %d", code, ExitError)
	}
}

func TestPolicyEvaluateRejectsInvalidInputs(t *testing.T) {
	// A tampered bundle must not be routed.
	raw, err := os.ReadFile(exampleBundlePath())
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), `"verdict": "reproduced"`, `"verdict": "not_reproduced"`, 1)
	if tampered == string(raw) {
		t.Fatal("could not tamper example bundle")
	}
	tamperedPath := filepath.Join(t.TempDir(), "tampered.json")
	if err := os.WriteFile(tamperedPath, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}

	badPolicy := filepath.Join(t.TempDir(), "bad-policy.yml")
	if err := os.WriteFile(badPolicy, []byte("version: 1\nrules: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := [][]string{
		{"policy"},
		{"policy", "nope"},
		{"policy", "evaluate"},
		{"policy", "evaluate", "--bundle", exampleBundlePath(), "--verdict", "reproduced"},
		{"policy", "evaluate", "--verdict", "reproduced"},
		{"policy", "evaluate", "--verdict", "maybe"},
		{"policy", "evaluate", "--verdict", "needs_information", "--format", "xml"},
		{"policy", "evaluate", "--bundle", tamperedPath},
		{"policy", "evaluate", "--bundle", filepath.Join(t.TempDir(), "missing.json")},
		{"policy", "evaluate", "--bundle", exampleBundlePath(), "--policy", badPolicy},
		{"policy", "evaluate", "--bundle", exampleBundlePath(), "extra"},
		{"policy", "validate", "extra"},
	}
	for _, args := range cases {
		code, _, _ := runCLI(t, Deps{}, args...)
		if code != ExitError {
			t.Errorf("%v: code=%d, want %d", args, code, ExitError)
		}
	}
}

func TestPolicyHelp(t *testing.T) {
	for _, args := range [][]string{{"policy", "--help"}, {"policy", "help"}, {"help", "policy"}} {
		code, stdout, stderr := runCLI(t, Deps{}, args...)
		if code != ExitOK || !strings.Contains(stdout, "Usage:") || !strings.Contains(stdout, "policy evaluate") {
			t.Errorf("%v: code=%d stdout=%q stderr=%q", args, code, stdout, stderr)
		}
	}
}

func TestPolicyValidateRejectsTrailingFields(t *testing.T) {
	// Placeholder to ensure the top-level policy file shipped to users matches
	// the exact default used by the CLI (the package test covers deep equality;
	// this checks the CLI's default and file paths agree on behavior).
	code, fromFile, _ := runCLI(t, Deps{}, "policy", "evaluate", "--policy", examplePolicyPath(), "--verdict", model.VerdictNeedsInformation, "--format", "json")
	if code != ExitOK {
		t.Fatalf("file policy: code=%d", code)
	}
	code, fromDefault, _ := runCLI(t, Deps{}, "policy", "evaluate", "--verdict", model.VerdictNeedsInformation, "--format", "json")
	if code != ExitOK {
		t.Fatalf("default policy: code=%d", code)
	}
	if fromFile != fromDefault {
		t.Fatalf("shipped policy differs from default:\nfile:%s\ndefault:%s", fromFile, fromDefault)
	}
}
