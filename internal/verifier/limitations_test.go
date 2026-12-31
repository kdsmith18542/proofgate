package verifier

import (
	"reflect"
	"strings"
	"testing"

	"proofgate/internal/model"
)

func TestLimitations(t *testing.T) {
	tests := []struct {
		name    string
		outcome Outcome
		want    []string
	}{
		{
			name:    "reproduced without patch",
			outcome: Outcome{Verdict: model.VerdictReproduced},
			want:    []string{"A reproduced verdict confirms only the observed behavior under the recorded recipe and conditions"},
		},
		{
			name: "reproduced with passed patch",
			outcome: Outcome{Verdict: model.VerdictReproduced, PatchCheck: &model.PatchCheck{
				Evaluated: true, Passed: true, Note: "Patch check passed."}},
			want: []string{
				"A reproduced verdict confirms only the observed behavior",
				"The patch check passed only under the recorded conditions",
				"does not prove the patch is complete, safe, or effective for other inputs",
			},
		},
		{
			name: "reproduced with failed patch",
			outcome: Outcome{Verdict: model.VerdictReproduced, PatchCheck: &model.PatchCheck{
				Evaluated: true, Passed: false, Note: "Patch check did not pass."}},
			want: []string{
				"A reproduced verdict confirms only the observed behavior",
				"The patch check did not pass",
				"does not prove that the patch is ineffective in general",
			},
		},
		{
			name:    "not reproduced without patch",
			outcome: Outcome{Verdict: model.VerdictNotReproduced},
			want: []string{
				"not_reproduced does not mean the report is false",
				"only means the vulnerable signal was not observed under these recorded conditions",
			},
		},
		{
			name: "not reproduced with failed patch",
			outcome: Outcome{Verdict: model.VerdictNotReproduced, PatchCheck: &model.PatchCheck{
				Evaluated: true, Passed: false, Note: "Patch check did not pass."}},
			want: []string{
				"not_reproduced does not mean the report is false",
				"The patch check was not marked as passed because the vulnerable signal was not reproduced in the before runs",
				"this says nothing about whether the patch is effective",
			},
		},
		{
			name:    "needs information without patch",
			outcome: Outcome{Verdict: model.VerdictNeedsInformation},
			want: []string{
				"With needs_information, no conclusion can be drawn about whether the vulnerability exists",
				"recorded inputs were not sufficient to complete a valid verification",
			},
		},
		{
			name: "needs information with failed patch",
			outcome: Outcome{Verdict: model.VerdictNeedsInformation, PatchCheck: &model.PatchCheck{
				Evaluated: true, Passed: false}},
			want: []string{
				"With needs_information, no conclusion can be drawn about whether the vulnerability exists",
				"The patch check was not marked as passed because there was no valid reproduced-before and clean-after comparison",
				"this says nothing about whether the patch is effective",
			},
		},
		{
			name:    "inconclusive without patch",
			outcome: Outcome{Verdict: model.VerdictInconclusive},
			want: []string{
				"With inconclusive, no conclusion can be drawn about whether the vulnerability exists",
				"runs did not produce a complete, consistent result",
			},
		},
		{
			name: "inconclusive with failed patch",
			outcome: Outcome{Verdict: model.VerdictInconclusive, PatchCheck: &model.PatchCheck{
				Evaluated: true, Passed: false}},
			want: []string{
				"With inconclusive, no conclusion can be drawn about whether the vulnerability exists",
				"The patch check was not marked as passed because there was no valid reproduced-before and clean-after comparison",
				"this says nothing about whether the patch is effective",
			},
		},
		{
			name:    "unrecognized verdict without patch",
			outcome: Outcome{Verdict: "unknown_verdict"},
			want:    []string{"No conclusion can be drawn because the verdict is not one of the recognized ProofGate verdicts"},
		},
		{
			name:    "zero outcome without patch",
			outcome: Outcome{},
			want:    []string{"No conclusion can be drawn because the verdict is not one of the recognized ProofGate verdicts"},
		},
		{
			name: "patch present but not evaluated",
			outcome: Outcome{Verdict: model.VerdictReproduced, PatchCheck: &model.PatchCheck{
				Evaluated: false, Passed: false}},
			want: []string{"The candidate patch was not evaluated; no conclusion is drawn about whether it fixes the reported behavior"},
		},
		{
			name: "passed patch with non-reproduced verdict is flagged unverified",
			outcome: Outcome{Verdict: model.VerdictNotReproduced, PatchCheck: &model.PatchCheck{
				Evaluated: true, Passed: true}},
			want: []string{
				"not_reproduced does not mean the report is false",
				"marked as passed, but a patch is only credited when the vulnerable signal was reproduced in the before runs and the after runs were clean",
				"treat this patch result as unverified",
			},
		},
		{
			name: "passed patch without evaluation is flagged unverified",
			outcome: Outcome{Verdict: model.VerdictReproduced, PatchCheck: &model.PatchCheck{
				Evaluated: false, Passed: true}},
			want: []string{
				"marked as passed, but a patch is only credited when the vulnerable signal was reproduced in the before runs and the after runs were clean",
				"treat this patch result as unverified",
			},
		},
		{
			name: "passed patch on inconclusive verdict is flagged unverified",
			outcome: Outcome{Verdict: model.VerdictInconclusive, PatchCheck: &model.PatchCheck{
				Evaluated: true, Passed: true}},
			want: []string{
				"With inconclusive, no conclusion can be drawn about whether the vulnerability exists",
				"treat this patch result as unverified",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Limitations(tc.outcome)

			if len(got) < 2 {
				t.Errorf("Limitations returned %d statements, want at least 2: %q", len(got), got)
			}
			checkTextList(t, "Limitations", got, 2)

			wants := append(append([]string(nil), generalLimitations...), tc.want...)
			containsAll(t, "Limitations", got, wants)

			again := Limitations(tc.outcome)
			if !reflect.DeepEqual(got, again) {
				t.Errorf("Limitations is not deterministic:\nfirst  = %q\nsecond = %q", got, again)
			}

			// The returned slice is fresh: mutating one result must not affect
			// a later call.
			original := got[0]
			got[0] = "mutated"
			fresh := Limitations(tc.outcome)
			if fresh[0] != original {
				t.Errorf("mutating a returned Limitations slice affected a later call: got %q, want %q", fresh[0], original)
			}
		})
	}
}

// TestLimitationsNotReproducedExplicitlyNotFalse verifies the mandatory
// non-accusatory wording: the only mention of "false" is the explicit
// disclaimer, and the scope is stated as "not observed under these recorded
// conditions".
func TestLimitationsNotReproducedExplicitlyNotFalse(t *testing.T) {
	got := Limitations(Outcome{Verdict: model.VerdictNotReproduced})

	const disclaimer = "not_reproduced does not mean the report is false"
	found := false
	for _, statement := range got {
		if strings.Contains(statement, "false") {
			if !strings.Contains(statement, disclaimer) {
				t.Errorf("not_reproduced limitation mentions false outside the explicit disclaimer: %q", statement)
			} else {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("not_reproduced limitation must explicitly state that it does not mean the report is false: %q", got)
	}
	joined := strings.Join(got, "\n")
	if !strings.Contains(joined, "not observed under these recorded conditions") {
		t.Errorf("not_reproduced limitation must state that the signal was not observed under these conditions: %q", got)
	}
	// The same disclaimer must be present when a patch check was requested.
	withPatch := Limitations(Outcome{Verdict: model.VerdictNotReproduced, PatchCheck: &model.PatchCheck{Evaluated: true, Passed: false}})
	containsAll(t, "Limitations", withPatch, []string{disclaimer, "not observed under these recorded conditions"})
}

// TestLimitationsIncompleteVerdictsStateWhatCannotBeConcluded pins the
// mandatory "no conclusion" wording for needs_information and inconclusive.
func TestLimitationsIncompleteVerdictsStateWhatCannotBeConcluded(t *testing.T) {
	for _, verdict := range []string{model.VerdictNeedsInformation, model.VerdictInconclusive} {
		t.Run(verdict, func(t *testing.T) {
			got := Limitations(Outcome{Verdict: verdict})
			containsAll(t, "Limitations", got, []string{
				"no conclusion can be drawn about whether the vulnerability exists or whether a patch addresses it",
				"only the conditions recorded in this bundle",
				"does not by itself establish exploitability in every deployment",
				"not a guarantee that no other vulnerability exists",
			})
			// These verdicts must never be softened into not_reproduced wording.
			joined := strings.Join(got, "\n")
			if strings.Contains(joined, "not_reproduced does not mean") {
				t.Errorf("%s limitations must not borrow not_reproduced wording: %q", verdict, got)
			}
		})
	}
}

// TestLimitationsMinimumsWithoutPatchAndWithPatch checks the minimum shape
// for every verdict with and without a patch check, including the unknown
// verdict fallback.
func TestLimitationsMinimumsWithoutPatchAndWithPatch(t *testing.T) {
	verdicts := []string{
		model.VerdictReproduced,
		model.VerdictNotReproduced,
		model.VerdictNeedsInformation,
		model.VerdictInconclusive,
		"",
		"unknown_verdict",
	}
	patchStates := []*model.PatchCheck{
		nil,
		{Evaluated: false, Passed: false},
		{Evaluated: true, Passed: false},
		{Evaluated: true, Passed: true},
	}
	for _, verdict := range verdicts {
		for _, pc := range patchStates {
			outcome := Outcome{Verdict: verdict, PatchCheck: pc}
			got := Limitations(outcome)
			if len(got) < 2 {
				t.Errorf("Limitations(%q, patch=%v) returned %d statements, want at least 2", verdict, pc != nil, len(got))
			}
			for i, statement := range got {
				if strings.TrimSpace(statement) == "" {
					t.Errorf("Limitations(%q, patch=%v)[%d] is empty", verdict, pc != nil, i)
				}
			}
			containsAll(t, "Limitations", got, generalLimitations)
			if pc != nil {
				joined := strings.ToLower(strings.Join(got, "\n"))
				if !strings.Contains(joined, "patch") {
					t.Errorf("Limitations(%q, patch=%v) has no patch-related statement: %q", verdict, pc != nil, got)
				}
			}
		}
	}
}
