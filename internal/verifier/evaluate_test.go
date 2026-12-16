package verifier

import (
	"reflect"
	"slices"
	"testing"

	"proofgate/internal/model"
)

// evaluateCase describes one Evaluate transition and the expectations that go
// with it. Every case also checks determinism, non-mutation, non-empty
// reasons, empty commit fields and wall-clock-free, non-accusatory text.
type evaluateCase struct {
	name             string
	in               Input
	wantVerdict      string
	wantPatch        bool
	wantEvaluated    bool
	wantPassed       bool
	wantNoteContains []string
	wantNoteAbsent   []string
	wantReasons      []string
	wantReasonAbsent []string
}

func (tc evaluateCase) check(t *testing.T) {
	t.Helper()

	beforeSnapshot := slices.Clone(tc.in.Before)
	afterSnapshot := slices.Clone(tc.in.After)

	got := Evaluate(tc.in)

	if got.Verdict != tc.wantVerdict {
		t.Errorf("Verdict = %q, want %q; reasons = %q", got.Verdict, tc.wantVerdict, got.Reasons)
	}

	checkTextList(t, "Reasons", got.Reasons, 1)
	containsAll(t, "Reasons", got.Reasons, tc.wantReasons)
	absentAll(t, "Reasons", got.Reasons, tc.wantReasonAbsent)

	if tc.wantPatch {
		if got.PatchCheck == nil {
			t.Fatalf("PatchCheck = nil, want a patch check; reasons = %q", got.Reasons)
		}
		pc := got.PatchCheck
		if pc.Evaluated != tc.wantEvaluated {
			t.Errorf("PatchCheck.Evaluated = %v, want %v", pc.Evaluated, tc.wantEvaluated)
		}
		if pc.Passed != tc.wantPassed {
			t.Errorf("PatchCheck.Passed = %v, want %v; note = %q", pc.Passed, tc.wantPassed, pc.Note)
		}
		if pc.BaseCommit != "" {
			t.Errorf("PatchCheck.BaseCommit = %q, want empty (the app fills it)", pc.BaseCommit)
		}
		if pc.HeadCommit != "" {
			t.Errorf("PatchCheck.HeadCommit = %q, want empty (the app fills it)", pc.HeadCommit)
		}
		checkTextList(t, "PatchCheck.Note", []string{pc.Note}, 1)
		containsAll(t, "PatchCheck.Note", []string{pc.Note}, tc.wantNoteContains)
		absentAll(t, "PatchCheck.Note", []string{pc.Note}, tc.wantNoteAbsent)
	} else if got.PatchCheck != nil {
		t.Errorf("PatchCheck = %+v, want nil", got.PatchCheck)
	}

	// Evaluate must be a pure function: same Input, same Outcome.
	again := Evaluate(tc.in)
	if !reflect.DeepEqual(got, again) {
		t.Errorf("Evaluate is not deterministic:\nfirst  = %+v\nsecond = %+v", got, again)
	}

	// Evaluate must not mutate or reorder the caller's slices.
	if !reflect.DeepEqual(beforeSnapshot, tc.in.Before) {
		t.Errorf("Evaluate mutated Input.Before:\nbefore = %+v\nafter  = %+v", beforeSnapshot, tc.in.Before)
	}
	if !reflect.DeepEqual(afterSnapshot, tc.in.After) {
		t.Errorf("Evaluate mutated Input.After:\nbefore = %+v\nafter  = %+v", afterSnapshot, tc.in.After)
	}
}

func runEvaluateCases(t *testing.T, cases []evaluateCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, tc.check)
	}
}

func TestEvaluateNeedsInformation(t *testing.T) {
	summary := "Verdict needs_information"

	cases := []evaluateCase{
		{
			name:        "no before runs and no patch",
			in:          Input{Recipe: testRecipe()},
			wantVerdict: model.VerdictNeedsInformation,
			wantReasons: []string{
				"No before runs were recorded: 0 of 3 required before runs are present.",
				summary,
			},
			wantReasonAbsent: []string{"Verdict inconclusive", "Verdict reproduced", "Verdict not_reproduced"},
		},
		{
			name:        "empty non-nil before slice and no patch",
			in:          Input{Recipe: testRecipe(), Before: []model.Run{}},
			wantVerdict: model.VerdictNeedsInformation,
			wantReasons: []string{"No before runs were recorded: 0 of 3 required before runs are present.", summary},
		},
		{
			name:        "before fewer than required even though all signals",
			in:          Input{Recipe: testRecipe(), Before: beforeRuns(outcomeSignal, outcomeSignal)},
			wantVerdict: model.VerdictNeedsInformation,
			wantReasons: []string{"Before run count does not match the recipe: 2 recorded, 3 required.", summary},
			// The executions that did run are never treated as a full phase.
			wantReasonAbsent: []string{"No before runs were recorded", "All 3 before runs produced"},
		},
		{
			name:        "before more than required even though all signals",
			in:          Input{Recipe: testRecipe(), Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal, outcomeSignal)},
			wantVerdict: model.VerdictNeedsInformation,
			wantReasons: []string{"Before run count does not match the recipe: 4 recorded, 3 required.", summary},
		},
		{
			name:             "runs per phase zero with before runs",
			in:               Input{Recipe: recipeWithRuns(0), Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal)},
			wantVerdict:      model.VerdictNeedsInformation,
			wantReasons:      []string{"Recipe runs_per_phase is 0; a positive runs_per_phase is required to evaluate the recipe.", summary},
			wantReasonAbsent: []string{"Before run count does not match"},
		},
		{
			name:        "runs per phase negative with before runs",
			in:          Input{Recipe: recipeWithRuns(-1), Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal)},
			wantVerdict: model.VerdictNeedsInformation,
			wantReasons: []string{"Recipe runs_per_phase is -1; a positive runs_per_phase is required to evaluate the recipe.", summary},
		},
		{
			name:        "runs per phase zero with no runs",
			in:          Input{Recipe: recipeWithRuns(0)},
			wantVerdict: model.VerdictNeedsInformation,
			wantReasons: []string{
				"Recipe runs_per_phase is 0; a positive runs_per_phase is required to evaluate the recipe.",
				"No before runs were recorded.",
				summary,
			},
		},
		{
			name:        "patch requested but no after runs",
			in:          Input{Recipe: testRecipe(), PatchRequested: true, Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal)},
			wantVerdict: model.VerdictNeedsInformation,
			wantReasons: []string{
				"Patch check was requested but no after runs were recorded: 0 of 3 required after runs are present.",
				summary,
			},
			wantReasonAbsent: []string{"All 3 before runs produced", "Patch check passed"},
		},
		{
			name:        "patch requested with empty non-nil after slice",
			in:          Input{Recipe: testRecipe(), PatchRequested: true, Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal), After: []model.Run{}},
			wantVerdict: model.VerdictNeedsInformation,
			wantReasons: []string{"Patch check was requested but no after runs were recorded: 0 of 3 required after runs are present.", summary},
		},
		{
			name: "patch requested with fewer after runs",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal),
				After:  afterRuns(outcomeNoSignal, outcomeNoSignal)},
			wantVerdict:      model.VerdictNeedsInformation,
			wantReasons:      []string{"After run count does not match the recipe for the requested patch check: 2 recorded, 3 required.", summary},
			wantReasonAbsent: []string{"Patch check passed", "No before run produced"},
		},
		{
			name: "patch requested with more after runs",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal),
				After:  afterRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal, outcomeNoSignal)},
			wantVerdict: model.VerdictNeedsInformation,
			wantReasons: []string{"After run count does not match the recipe for the requested patch check: 4 recorded, 3 required.", summary},
		},
		{
			name: "missing after runs and short before phase",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeSignal)},
			wantVerdict: model.VerdictNeedsInformation,
			wantReasons: []string{
				"Before run count does not match the recipe: 2 recorded, 3 required.",
				"Patch check was requested but no after runs were recorded: 0 of 3 required after runs are present.",
				summary,
			},
		},
		{
			name:        "missing before and missing after when patch requested",
			in:          Input{Recipe: testRecipe(), PatchRequested: true},
			wantVerdict: model.VerdictNeedsInformation,
			wantReasons: []string{
				"No before runs were recorded: 0 of 3 required before runs are present.",
				"Patch check was requested but no after runs were recorded: 0 of 3 required after runs are present.",
				summary,
			},
		},
		{
			name: "all before clean but patch requested and after missing",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal)},
			wantVerdict: model.VerdictNeedsInformation,
			wantReasons: []string{"Patch check was requested but no after runs were recorded: 0 of 3 required after runs are present.", summary},
			// Missing after executions cannot silently become a not_reproduced/patch outcome.
			wantReasonAbsent: []string{"No before run produced", "Patch check did not pass"},
		},
		{
			name: "incomplete before phase with timeout is needs_information first",
			in: Input{Recipe: testRecipe(),
				Before: beforeRuns(outcomeSignal, outcomeTimeout)},
			wantVerdict:      model.VerdictNeedsInformation,
			wantReasons:      []string{"Before run count does not match the recipe: 2 recorded, 3 required.", summary},
			wantReasonAbsent: []string{"Verdict inconclusive", "At least one before run"},
		},
		{
			name: "reproduced before with short after phase is needs_information not reproduced",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal),
				After:  afterRuns(outcomeNoSignal, outcomeNoSignal)},
			wantVerdict:      model.VerdictNeedsInformation,
			wantReasons:      []string{"After run count does not match the recipe for the requested patch check: 2 recorded, 3 required.", summary},
			wantReasonAbsent: []string{"Verdict reproduced", "Patch check passed"},
		},
		{
			name: "short before and short after when patch requested",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeSignal),
				After:  afterRuns(outcomeNoSignal, outcomeNoSignal)},
			wantVerdict: model.VerdictNeedsInformation,
			wantReasons: []string{
				"Before run count does not match the recipe: 2 recorded, 3 required.",
				"After run count does not match the recipe for the requested patch check: 2 recorded, 3 required.",
				summary,
			},
		},
		{
			name:             "runs per phase zero with patch requested and after runs present",
			in:               Input{Recipe: recipeWithRuns(0), PatchRequested: true, Before: beforeRuns(outcomeSignal), After: afterRuns(outcomeNoSignal)},
			wantVerdict:      model.VerdictNeedsInformation,
			wantReasons:      []string{"Recipe runs_per_phase is 0; a positive runs_per_phase is required to evaluate the recipe.", summary},
			wantReasonAbsent: []string{"After run count does not match", "Patch check was requested but no after runs"},
		},
		{
			name:        "runs per phase zero with patch requested and no after runs",
			in:          Input{Recipe: recipeWithRuns(0), PatchRequested: true},
			wantVerdict: model.VerdictNeedsInformation,
			wantReasons: []string{
				"Recipe runs_per_phase is 0; a positive runs_per_phase is required to evaluate the recipe.",
				"No before runs were recorded.",
				"Patch check was requested but no after runs were recorded.",
				summary,
			},
		},
	}

	runEvaluateCases(t, cases)
}

func TestEvaluateInconclusive(t *testing.T) {
	cases := []evaluateCase{
		{
			name:        "before timeout among signals",
			in:          Input{Recipe: testRecipe(), Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeTimeout)},
			wantVerdict: model.VerdictInconclusive,
			wantReasons: []string{
				"At least one before run did not yield a usable outcome: 1 timeout, 0 error, 0 unknown.",
				"Before run outcomes (3 runs): 2 vulnerable_signal, 0 no_vulnerable_signal, 1 timeout, 0 error, 0 unknown.",
				"Verdict inconclusive",
			},
			wantReasonAbsent: []string{"The before runs conflict", "All 3 before runs produced", "No before run produced"},
		},
		{
			name:        "before all timeout",
			in:          Input{Recipe: testRecipe(), Before: beforeRuns(outcomeTimeout, outcomeTimeout, outcomeTimeout)},
			wantVerdict: model.VerdictInconclusive,
			wantReasons: []string{
				"3 timeout, 0 error, 0 unknown.",
				"Before run outcomes (3 runs): 0 vulnerable_signal, 0 no_vulnerable_signal, 3 timeout, 0 error, 0 unknown.",
			},
		},
		{
			name:        "before error among signals",
			in:          Input{Recipe: testRecipe(), Before: beforeRuns(outcomeSignal, outcomeError, outcomeSignal)},
			wantVerdict: model.VerdictInconclusive,
			wantReasons: []string{
				"0 timeout, 1 error, 0 unknown.",
				"Before run outcomes (3 runs): 2 vulnerable_signal, 0 no_vulnerable_signal, 0 timeout, 1 error, 0 unknown.",
			},
			wantReasonAbsent: []string{"conflict", "All 3 before runs produced"},
		},
		{
			name:        "before unknown outcome among signals",
			in:          Input{Recipe: testRecipe(), Before: beforeRuns(outcomeSignal, outcomeUnknown, outcomeSignal)},
			wantVerdict: model.VerdictInconclusive,
			wantReasons: []string{
				"0 timeout, 0 error, 1 unknown.",
				"Before run outcomes (3 runs): 2 vulnerable_signal, 0 no_vulnerable_signal, 0 timeout, 0 error, 1 unknown.",
			},
			wantReasonAbsent: []string{"All 3 before runs produced"},
		},
		{
			name:        "before empty-string outcome counts as unknown",
			in:          Input{Recipe: testRecipe(), Before: beforeRuns(outcomeNoSignal, outcomeEmpty, outcomeNoSignal)},
			wantVerdict: model.VerdictInconclusive,
			wantReasons: []string{
				"0 timeout, 0 error, 1 unknown.",
				"Before run outcomes (3 runs): 0 vulnerable_signal, 2 no_vulnerable_signal, 0 timeout, 0 error, 1 unknown.",
			},
			wantReasonAbsent: []string{"No before run produced"},
		},
		{
			name:        "before conflict between signal and no signal",
			in:          Input{Recipe: testRecipe(), Before: beforeRuns(outcomeSignal, outcomeNoSignal, outcomeSignal)},
			wantVerdict: model.VerdictInconclusive,
			wantReasons: []string{
				"The before runs conflict: 2 vulnerable_signal and 1 no_vulnerable_signal were observed.",
				"Before run outcomes (3 runs): 2 vulnerable_signal, 1 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown.",
				"Verdict inconclusive",
			},
			wantReasonAbsent: []string{"At least one before run", "All 3 before runs produced", "No before run produced"},
		},
		{
			name:        "before conflict with timeout reports both",
			in:          Input{Recipe: testRecipe(), Before: beforeRuns(outcomeSignal, outcomeNoSignal, outcomeTimeout)},
			wantVerdict: model.VerdictInconclusive,
			wantReasons: []string{
				"At least one before run did not yield a usable outcome: 1 timeout, 0 error, 0 unknown.",
				"The before runs conflict: 1 vulnerable_signal and 1 no_vulnerable_signal were observed.",
				"Before run outcomes (3 runs): 1 vulnerable_signal, 1 no_vulnerable_signal, 1 timeout, 0 error, 0 unknown.",
			},
		},
		{
			name:        "before all clean plus one timeout is not not_reproduced",
			in:          Input{Recipe: testRecipe(), Before: beforeRuns(outcomeNoSignal, outcomeNoSignal, outcomeTimeout)},
			wantVerdict: model.VerdictInconclusive,
			wantReasons: []string{
				"At least one before run did not yield a usable outcome: 1 timeout, 0 error, 0 unknown.",
				"Before run outcomes (3 runs): 0 vulnerable_signal, 2 no_vulnerable_signal, 1 timeout, 0 error, 0 unknown.",
			},
			wantReasonAbsent: []string{"conflict", "No before run produced"},
		},
		{
			name:        "before all signals plus one error is not reproduced",
			in:          Input{Recipe: testRecipe(), Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeError)},
			wantVerdict: model.VerdictInconclusive,
			wantReasons: []string{
				"0 timeout, 1 error, 0 unknown.",
				"Before run outcomes (3 runs): 2 vulnerable_signal, 0 no_vulnerable_signal, 0 timeout, 1 error, 0 unknown.",
			},
			wantReasonAbsent: []string{"All 3 before runs produced"},
		},
		{
			name:        "before all clean plus unknown is not not_reproduced",
			in:          Input{Recipe: testRecipe(), Before: beforeRuns(outcomeNoSignal, outcomeNoSignal, outcomeUnknown)},
			wantVerdict: model.VerdictInconclusive,
			wantReasons: []string{
				"0 timeout, 0 error, 1 unknown.",
				"Before run outcomes (3 runs): 0 vulnerable_signal, 2 no_vulnerable_signal, 0 timeout, 0 error, 1 unknown.",
			},
			wantReasonAbsent: []string{"No before run produced"},
		},
		{
			name:        "before phase label mismatch makes phase inconsistent",
			in:          Input{Recipe: testRecipe(), Before: withPhase(beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal), 1, model.PhaseAfter)},
			wantVerdict: model.VerdictInconclusive,
			wantReasons: []string{
				`The before input is inconsistent: 1 of 3 records have a phase label other than "before" (first mismatch at record 2, labelled "after").`,
				"Before run outcomes (3 runs): 3 vulnerable_signal, 0 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown.",
				"Verdict inconclusive",
			},
			wantReasonAbsent: []string{"All 3 before runs produced"},
		},
		{
			name:        "before empty phase label counts as mismatch",
			in:          Input{Recipe: testRecipe(), Before: withPhase(beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal), 0, "")},
			wantVerdict: model.VerdictInconclusive,
			wantReasons: []string{
				`The before input is inconsistent: 1 of 3 records have a phase label other than "before" (first mismatch at record 1, labelled "").`,
			},
		},
		{
			name: "inconclusive before with patch requested and clean after never passes",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeNoSignal, outcomeSignal),
				After:  afterRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal)},
			wantVerdict:   model.VerdictInconclusive,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons:   []string{"The before runs conflict", "Patch check did not pass: the before phase was inconclusive", "0 vulnerable_signal, 3 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown."},
			wantNoteContains: []string{
				"Patch check did not pass",
				"before phase was inconclusive",
				"no valid patch comparison could be made",
				"0 vulnerable_signal, 3 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown",
			},
			wantNoteAbsent: []string{"Patch check passed"},
		},
		{
			name: "inconclusive before with patch requested and incomplete after never passes",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeTimeout),
				After:  afterRuns(outcomeNoSignal, outcomeNoSignal, outcomeTimeout)},
			wantVerdict:   model.VerdictInconclusive,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons:   []string{"Patch check did not pass: the before phase was inconclusive", "0 vulnerable_signal, 2 no_vulnerable_signal, 1 timeout, 0 error, 0 unknown."},
			wantNoteContains: []string{
				"before phase was inconclusive",
				"no valid patch comparison could be made",
				"0 vulnerable_signal, 2 no_vulnerable_signal, 1 timeout, 0 error, 0 unknown",
			},
		},
		{
			name: "inconclusive before with patch requested and mislabelled after",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeNoSignal, outcomeSignal),
				After:  withPhase(afterRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal), 0, model.PhaseBefore)},
			wantVerdict:   model.VerdictInconclusive,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons: []string{
				"The before runs conflict",
				`The after input is inconsistent: 1 of 3 records have a phase label other than "after" (first mismatch at record 1, labelled "before").`,
				"Patch check did not pass: the before phase was inconclusive",
			},
			wantNoteContains: []string{
				"before phase was inconclusive",
				`not labelled consistently as the "after" phase`,
				"patch could not be validly compared",
			},
		},
	}

	runEvaluateCases(t, cases)
}

func TestEvaluateNotReproduced(t *testing.T) {
	cases := []evaluateCase{
		{
			name:        "all before clean without patch",
			in:          Input{Recipe: testRecipe(), Before: beforeRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal)},
			wantVerdict: model.VerdictNotReproduced,
			wantReasons: []string{"No before run produced the vulnerable signal: 0 vulnerable_signal, 3 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown."},
			// The verdict text never calls the report false (the Limitations
			// disclaimer is tested separately).
			wantReasonAbsent: []string{"false", "after", "Patch check"},
		},
		{
			name: "all before clean with patch requested and clean after is never passed",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal),
				After:  afterRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal)},
			wantVerdict:   model.VerdictNotReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons: []string{
				"No before run produced the vulnerable signal: 0 vulnerable_signal, 3 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown.",
				"Patch check did not pass: the vulnerable signal was not reproduced in the before runs, so no after-run outcome can make the patch pass: 0 vulnerable_signal, 3 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown.",
			},
			wantReasonAbsent: []string{"false"},
			wantNoteContains: []string{
				"Patch check did not pass",
				"before runs did not reproduce the vulnerable signal",
				"no reproduced behavior for the patch to remove",
				"even though all 3 after runs produced no vulnerable signal",
			},
			wantNoteAbsent: []string{"Patch check passed"},
		},
		{
			name: "all before clean with patch requested and still-vulnerable after is never passed",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal),
				After:  afterRuns(outcomeSignal, outcomeSignal, outcomeSignal)},
			wantVerdict:   model.VerdictNotReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons: []string{
				"No before run produced the vulnerable signal: 0 vulnerable_signal, 3 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown.",
				"Patch check did not pass: the vulnerable signal was not reproduced in the before runs, so no after-run outcome can make the patch pass: 3 vulnerable_signal, 0 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown.",
			},
			wantNoteContains: []string{
				"before runs did not reproduce the vulnerable signal",
				"all 3 after runs produced vulnerable_signal",
				"never marked as passed when the base behavior was not reproduced",
			},
			wantNoteAbsent: []string{"Patch check passed"},
		},
		{
			name: "all before clean with patch requested and conflicting after is never passed",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal),
				After:  afterRuns(outcomeSignal, outcomeNoSignal, outcomeNoSignal)},
			wantVerdict:   model.VerdictNotReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons: []string{
				"Patch check did not pass: the vulnerable signal was not reproduced in the before runs",
				"1 vulnerable_signal, 2 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown.",
			},
			wantNoteContains: []string{
				"before runs did not reproduce the vulnerable signal",
				"the after runs conflicted (1 vulnerable_signal, 2 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown)",
				"never marked as passed",
			},
		},
		{
			name: "all before clean with patch requested and timeout after is never passed",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal),
				After:  afterRuns(outcomeNoSignal, outcomeNoSignal, outcomeTimeout)},
			wantVerdict:   model.VerdictNotReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons: []string{
				"Patch check did not pass: the vulnerable signal was not reproduced in the before runs",
				"0 vulnerable_signal, 2 no_vulnerable_signal, 1 timeout, 0 error, 0 unknown.",
			},
			wantNoteContains: []string{
				"before runs did not reproduce the vulnerable signal",
				"the after comparison is incomplete (0 vulnerable_signal, 2 no_vulnerable_signal, 1 timeout, 0 error, 0 unknown)",
				"never marked as passed",
			},
		},
		{
			name: "all before clean with patch requested and error after is never passed",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal),
				After:  afterRuns(outcomeNoSignal, outcomeNoSignal, outcomeError)},
			wantVerdict:   model.VerdictNotReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons: []string{
				"Patch check did not pass: the vulnerable signal was not reproduced in the before runs",
				"0 vulnerable_signal, 2 no_vulnerable_signal, 0 timeout, 1 error, 0 unknown.",
			},
			wantNoteContains: []string{
				"the after comparison is incomplete (0 vulnerable_signal, 2 no_vulnerable_signal, 0 timeout, 1 error, 0 unknown)",
			},
		},
		{
			name: "all before clean with patch requested and unknown after is never passed",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal),
				After:  afterRuns(outcomeNoSignal, outcomeNoSignal, outcomeUnknown)},
			wantVerdict:   model.VerdictNotReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons: []string{
				"Patch check did not pass: the vulnerable signal was not reproduced in the before runs",
				"0 vulnerable_signal, 2 no_vulnerable_signal, 0 timeout, 0 error, 1 unknown.",
			},
			wantNoteContains: []string{
				"the after comparison is incomplete (0 vulnerable_signal, 2 no_vulnerable_signal, 0 timeout, 0 error, 1 unknown)",
			},
		},
		{
			name: "all before clean with patch requested and incomplete conflicting after is never passed",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal),
				After:  afterRuns(outcomeSignal, outcomeNoSignal, outcomeTimeout)},
			wantVerdict:   model.VerdictNotReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons: []string{
				"Patch check did not pass: the vulnerable signal was not reproduced in the before runs",
				"1 vulnerable_signal, 1 no_vulnerable_signal, 1 timeout, 0 error, 0 unknown.",
			},
			wantNoteContains: []string{
				"the after comparison is incomplete and conflicting (1 vulnerable_signal, 1 no_vulnerable_signal, 1 timeout, 0 error, 0 unknown)",
				"never marked as passed",
			},
		},
		{
			name: "all before clean with patch requested and mislabelled clean after is never passed",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal),
				After:  withPhase(afterRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal), 2, model.PhaseBefore)},
			wantVerdict:   model.VerdictNotReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons: []string{
				"No before run produced the vulnerable signal",
				`The after input is inconsistent: 1 of 3 records have a phase label other than "after" (first mismatch at record 3, labelled "before").`,
				"Patch check did not pass: the vulnerable signal was not reproduced in the before runs",
			},
			wantNoteContains: []string{
				"before runs did not reproduce the vulnerable signal",
				`the after run records are not labelled consistently as the "after" phase`,
				"the comparison is invalid",
				"never marked as passed",
			},
		},
		{
			name: "all before clean with patch requested and all-timeout after is never passed",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal),
				After:  afterRuns(outcomeTimeout, outcomeTimeout, outcomeTimeout)},
			wantVerdict:   model.VerdictNotReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantNoteContains: []string{
				"the after comparison is incomplete (0 vulnerable_signal, 0 no_vulnerable_signal, 3 timeout, 0 error, 0 unknown)",
				"never marked as passed",
			},
		},
		{
			name: "after runs are ignored when no patch is requested",
			in: Input{Recipe: testRecipe(),
				Before: beforeRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal),
				After:  afterRuns(outcomeSignal, outcomeSignal, outcomeSignal)},
			wantVerdict:      model.VerdictNotReproduced,
			wantReasons:      []string{"No before run produced the vulnerable signal: 0 vulnerable_signal, 3 no_vulnerable_signal"},
			wantReasonAbsent: []string{"after", "Patch check"},
		},
	}

	runEvaluateCases(t, cases)
}

func TestEvaluateReproduced(t *testing.T) {
	cases := []evaluateCase{
		{
			name:             "all before signal without patch",
			in:               Input{Recipe: testRecipe(), Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal)},
			wantVerdict:      model.VerdictReproduced,
			wantReasons:      []string{"All 3 before runs produced the vulnerable signal: 3 vulnerable_signal, 0 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown."},
			wantReasonAbsent: []string{"after", "Patch check"},
		},
		{
			name: "after runs are ignored when no patch is requested",
			in: Input{Recipe: testRecipe(),
				Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal),
				After:  afterRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal)},
			wantVerdict:      model.VerdictReproduced,
			wantReasons:      []string{"All 3 before runs produced the vulnerable signal: 3 vulnerable_signal, 0 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown."},
			wantReasonAbsent: []string{"after", "Patch check"},
		},
		{
			name: "all before signal with patch requested and clean after passes",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal),
				After:  afterRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal)},
			wantVerdict:   model.VerdictReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    true,
			wantReasons:   []string{"All 3 before runs produced the vulnerable signal: 3 vulnerable_signal, 0 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown.", "Patch check passed: all 3 after runs produced no vulnerable signal: 0 vulnerable_signal, 3 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown."},
			wantNoteContains: []string{
				"Patch check passed",
				"patched revision did not produce the vulnerable signal",
				"in any of the 3 after runs",
			},
			wantNoteAbsent: []string{"did not pass"},
		},
		{
			name: "all before signal with patch requested and still-vulnerable after does not pass",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal),
				After:  afterRuns(outcomeSignal, outcomeSignal, outcomeSignal)},
			wantVerdict:   model.VerdictReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons:   []string{"All 3 before runs produced the vulnerable signal: 3 vulnerable_signal, 0 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown.", "Patch check did not pass: all 3 after runs still produced the vulnerable signal: 3 vulnerable_signal, 0 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown."},
			wantNoteContains: []string{
				"Patch check did not pass",
				"all 3 after runs still produced the vulnerable signal",
				"did not change the observed outcome",
			},
			wantNoteAbsent: []string{"Patch check passed"},
		},
		{
			name: "all before signal with patch requested and after timeout does not pass",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal),
				After:  afterRuns(outcomeNoSignal, outcomeNoSignal, outcomeTimeout)},
			wantVerdict:   model.VerdictReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons:   []string{"All 3 before runs produced the vulnerable signal", "Patch check did not pass: the after comparison is incomplete: 0 vulnerable_signal, 2 no_vulnerable_signal, 1 timeout, 0 error, 0 unknown."},
			wantNoteContains: []string{
				"Patch check did not pass",
				"the after comparison is incomplete (0 vulnerable_signal, 2 no_vulnerable_signal, 1 timeout, 0 error, 0 unknown)",
				"not shown to remove the signal",
			},
			wantNoteAbsent: []string{"Patch check passed"},
		},
		{
			name: "all before signal with patch requested and after error does not pass",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal),
				After:  afterRuns(outcomeNoSignal, outcomeNoSignal, outcomeError)},
			wantVerdict:   model.VerdictReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons:   []string{"Patch check did not pass: the after comparison is incomplete: 0 vulnerable_signal, 2 no_vulnerable_signal, 0 timeout, 1 error, 0 unknown."},
			wantNoteContains: []string{
				"the after comparison is incomplete (0 vulnerable_signal, 2 no_vulnerable_signal, 0 timeout, 1 error, 0 unknown)",
				"not shown to remove the signal",
			},
		},
		{
			name: "all before signal with patch requested and after unknown outcome does not pass",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal),
				After:  afterRuns(outcomeNoSignal, outcomeNoSignal, outcomeUnknown)},
			wantVerdict:   model.VerdictReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons:   []string{"Patch check did not pass: the after comparison is incomplete: 0 vulnerable_signal, 2 no_vulnerable_signal, 0 timeout, 0 error, 1 unknown."},
			wantNoteContains: []string{
				"the after comparison is incomplete (0 vulnerable_signal, 2 no_vulnerable_signal, 0 timeout, 0 error, 1 unknown)",
			},
		},
		{
			name: "all before signal with patch requested and after empty outcome does not pass",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal),
				After:  afterRuns(outcomeNoSignal, outcomeNoSignal, outcomeEmpty)},
			wantVerdict:   model.VerdictReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons:   []string{"Patch check did not pass: the after comparison is incomplete: 0 vulnerable_signal, 2 no_vulnerable_signal, 0 timeout, 0 error, 1 unknown."},
			wantNoteContains: []string{
				"the after comparison is incomplete (0 vulnerable_signal, 2 no_vulnerable_signal, 0 timeout, 0 error, 1 unknown)",
			},
		},
		{
			name: "all before signal with patch requested and conflicting after does not pass",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal),
				After:  afterRuns(outcomeNoSignal, outcomeSignal, outcomeNoSignal)},
			wantVerdict:   model.VerdictReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons:   []string{"Patch check did not pass: the after runs conflicted: 1 vulnerable_signal, 2 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown."},
			wantNoteContains: []string{
				"Patch check did not pass",
				"the after runs conflicted (1 vulnerable_signal, 2 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown)",
				"behavior was not consistent",
			},
			wantNoteAbsent: []string{"Patch check passed"},
		},
		{
			name: "all before signal with patch requested and incomplete conflicting after does not pass",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal),
				After:  afterRuns(outcomeSignal, outcomeNoSignal, outcomeTimeout)},
			wantVerdict:   model.VerdictReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons:   []string{"Patch check did not pass: the after comparison is incomplete and conflicting: 1 vulnerable_signal, 1 no_vulnerable_signal, 1 timeout, 0 error, 0 unknown."},
			wantNoteContains: []string{
				"the after comparison is incomplete and conflicting (1 vulnerable_signal, 1 no_vulnerable_signal, 1 timeout, 0 error, 0 unknown)",
				"not shown to remove the signal",
			},
		},
		{
			name: "all before signal with two after signals and one timeout does not pass",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal),
				After:  afterRuns(outcomeSignal, outcomeSignal, outcomeTimeout)},
			wantVerdict:   model.VerdictReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons:   []string{"Patch check did not pass: the after comparison is incomplete: 2 vulnerable_signal, 0 no_vulnerable_signal, 1 timeout, 0 error, 0 unknown."},
			wantNoteContains: []string{
				"the after comparison is incomplete (2 vulnerable_signal, 0 no_vulnerable_signal, 1 timeout, 0 error, 0 unknown)",
			},
			wantNoteAbsent: []string{"conflicting", "Patch check passed"},
		},
		{
			name: "all before signal with all after timeouts does not pass",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal),
				After:  afterRuns(outcomeTimeout, outcomeTimeout, outcomeTimeout)},
			wantVerdict:   model.VerdictReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons:   []string{"Patch check did not pass: the after comparison is incomplete: 0 vulnerable_signal, 0 no_vulnerable_signal, 3 timeout, 0 error, 0 unknown."},
			wantNoteContains: []string{
				"the after comparison is incomplete (0 vulnerable_signal, 0 no_vulnerable_signal, 3 timeout, 0 error, 0 unknown)",
			},
		},
		{
			name: "all before signal with patch requested and mislabelled clean after does not pass",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal),
				After:  withPhase(afterRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal), 1, model.PhaseBefore)},
			wantVerdict:   model.VerdictReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons: []string{
				"All 3 before runs produced the vulnerable signal",
				`The after input is inconsistent: 1 of 3 records have a phase label other than "after" (first mismatch at record 2, labelled "before").`,
				"Patch check did not pass: the after run records are inconsistent, so the comparison is invalid: 0 vulnerable_signal, 3 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown.",
			},
			wantNoteContains: []string{
				"Patch check did not pass",
				`the after run records are not labelled consistently as the "after" phase`,
				"the comparison is invalid (0 vulnerable_signal, 3 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown)",
			},
			wantNoteAbsent: []string{"Patch check passed"},
		},
		{
			name: "all before signal with patch requested and mislabelled vulnerable after does not pass",
			in: Input{Recipe: testRecipe(), PatchRequested: true,
				Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal),
				After:  withPhase(afterRuns(outcomeSignal, outcomeSignal, outcomeSignal), 0, "")},
			wantVerdict:   model.VerdictReproduced,
			wantPatch:     true,
			wantEvaluated: true,
			wantPassed:    false,
			wantReasons: []string{
				`The after input is inconsistent: 1 of 3 records have a phase label other than "after" (first mismatch at record 1, labelled "").`,
				"Patch check did not pass: the after run records are inconsistent, so the comparison is invalid: 3 vulnerable_signal, 0 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown.",
			},
			wantNoteContains: []string{
				`the after run records are not labelled consistently as the "after" phase`,
				"the comparison is invalid (3 vulnerable_signal, 0 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown)",
			},
		},
	}

	runEvaluateCases(t, cases)
}

// TestEvaluateReturnsFreshSlices verifies that callers cannot corrupt the
// engine's output for later calls by mutating a returned slice.
func TestEvaluateReturnsFreshSlices(t *testing.T) {
	in := Input{Recipe: testRecipe(), PatchRequested: true,
		Before: beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal),
		After:  afterRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal)}

	first := Evaluate(in)
	if len(first.Reasons) == 0 || first.PatchCheck == nil {
		t.Fatalf("unexpected Outcome: %+v", first)
	}
	originalReason := first.Reasons[0]
	originalNote := first.PatchCheck.Note

	first.Reasons[0] = "mutated"
	first.PatchCheck.Note = "mutated"

	second := Evaluate(in)
	if second.Reasons[0] != originalReason {
		t.Errorf("mutating a previous Reasons slice changed a later result: got %q, want %q", second.Reasons[0], originalReason)
	}
	if second.PatchCheck == nil || second.PatchCheck.Note != originalNote {
		t.Errorf("mutating a previous PatchCheck changed a later result: got %+v", second.PatchCheck)
	}
}
