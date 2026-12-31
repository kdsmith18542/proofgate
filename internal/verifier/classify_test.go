package verifier

import (
	"testing"

	"proofgate/internal/model"
)

func TestClassifyRun(t *testing.T) {
	defaultRecipe := testRecipe()

	nonstandard := testRecipe()
	nonstandard.ExpectedBeforeExitCode = 2

	zeroBefore := testRecipe()
	zeroBefore.ExpectedBeforeExitCode = 0
	zeroBefore.ExpectedAfterExitCode = 2

	equalCodes := testRecipe()
	equalCodes.ExpectedBeforeExitCode = 3
	equalCodes.ExpectedAfterExitCode = 3

	tests := []struct {
		name     string
		recipe   model.Recipe
		phase    string
		exitCode int
		timedOut bool
		want     string
	}{
		// Timeout takes precedence over exit code and phase.
		{name: "timeout wins over before signal exit code", recipe: defaultRecipe, phase: model.PhaseBefore, exitCode: 1, timedOut: true, want: outcomeTimeout},
		{name: "timeout wins over before clean exit code", recipe: defaultRecipe, phase: model.PhaseBefore, exitCode: 0, timedOut: true, want: outcomeTimeout},
		{name: "timeout wins over after clean exit code", recipe: defaultRecipe, phase: model.PhaseAfter, exitCode: 0, timedOut: true, want: outcomeTimeout},
		{name: "timeout wins over after signal exit code", recipe: defaultRecipe, phase: model.PhaseAfter, exitCode: 1, timedOut: true, want: outcomeTimeout},
		{name: "timeout wins over unexpected exit code", recipe: defaultRecipe, phase: model.PhaseBefore, exitCode: 7, timedOut: true, want: outcomeTimeout},
		{name: "timeout wins over invalid phase", recipe: defaultRecipe, phase: "during", exitCode: 0, timedOut: true, want: outcomeTimeout},
		{name: "timeout accepts exit code minus one", recipe: defaultRecipe, phase: model.PhaseAfter, exitCode: -1, timedOut: true, want: outcomeTimeout},

		// Before-phase classification with the default recipe (before=1, after=0).
		{name: "before expected exit code is vulnerable signal", recipe: defaultRecipe, phase: model.PhaseBefore, exitCode: 1, want: outcomeSignal},
		{name: "before after exit code is no vulnerable signal", recipe: defaultRecipe, phase: model.PhaseBefore, exitCode: 0, want: outcomeNoSignal},
		{name: "before exit minus one without timeout is error", recipe: defaultRecipe, phase: model.PhaseBefore, exitCode: -1, want: outcomeError},
		{name: "before unexpected exit code two is error", recipe: defaultRecipe, phase: model.PhaseBefore, exitCode: 2, want: outcomeError},
		{name: "before unexpected exit code 124 is error", recipe: defaultRecipe, phase: model.PhaseBefore, exitCode: 124, want: outcomeError},
		{name: "before unexpected exit code 127 is error", recipe: defaultRecipe, phase: model.PhaseBefore, exitCode: 127, want: outcomeError},

		// After-phase classification with the default recipe (before=1, after=0).
		{name: "after expected exit code is no vulnerable signal", recipe: defaultRecipe, phase: model.PhaseAfter, exitCode: 0, want: outcomeNoSignal},
		{name: "after before exit code is vulnerable signal", recipe: defaultRecipe, phase: model.PhaseAfter, exitCode: 1, want: outcomeSignal},
		{name: "after exit minus one without timeout is error", recipe: defaultRecipe, phase: model.PhaseAfter, exitCode: -1, want: outcomeError},
		{name: "after unexpected exit code two is error", recipe: defaultRecipe, phase: model.PhaseAfter, exitCode: 2, want: outcomeError},
		{name: "after unexpected exit code 124 is error", recipe: defaultRecipe, phase: model.PhaseAfter, exitCode: 124, want: outcomeError},

		// Invalid phase labels are always errors when the run did not time out.
		{name: "empty phase is error", recipe: defaultRecipe, phase: "", exitCode: 0, want: outcomeError},
		{name: "empty phase with before exit code is error", recipe: defaultRecipe, phase: "", exitCode: 1, want: outcomeError},
		{name: "unknown phase is error", recipe: defaultRecipe, phase: "during", exitCode: 0, want: outcomeError},
		{name: "unknown phase with before exit code is error", recipe: defaultRecipe, phase: "during", exitCode: 1, want: outcomeError},
		{name: "phase labels are case sensitive", recipe: defaultRecipe, phase: "Before", exitCode: 1, want: outcomeError},
		{name: "phase labels are not trimmed", recipe: defaultRecipe, phase: " before", exitCode: 1, want: outcomeError},

		// Nonstandard recipe: before=2, after=0.
		{name: "nonstandard before expected code is signal", recipe: nonstandard, phase: model.PhaseBefore, exitCode: 2, want: outcomeSignal},
		{name: "nonstandard before after code is clean", recipe: nonstandard, phase: model.PhaseBefore, exitCode: 0, want: outcomeNoSignal},
		{name: "nonstandard before old default code is error", recipe: nonstandard, phase: model.PhaseBefore, exitCode: 1, want: outcomeError},
		{name: "nonstandard after clean code is clean", recipe: nonstandard, phase: model.PhaseAfter, exitCode: 0, want: outcomeNoSignal},
		{name: "nonstandard after before code is signal", recipe: nonstandard, phase: model.PhaseAfter, exitCode: 2, want: outcomeSignal},
		{name: "nonstandard after old default code is error", recipe: nonstandard, phase: model.PhaseAfter, exitCode: 1, want: outcomeError},

		// Inverted expectations: before=0, after=2.
		{name: "zero before code is signal before patch", recipe: zeroBefore, phase: model.PhaseBefore, exitCode: 0, want: outcomeSignal},
		{name: "zero before code is clean after patch", recipe: zeroBefore, phase: model.PhaseAfter, exitCode: 0, want: outcomeSignal},
		{name: "two after code is clean before patch", recipe: zeroBefore, phase: model.PhaseBefore, exitCode: 2, want: outcomeNoSignal},
		{name: "two after code is clean after patch", recipe: zeroBefore, phase: model.PhaseAfter, exitCode: 2, want: outcomeNoSignal},
		{name: "inverted unmatched before exit is error", recipe: zeroBefore, phase: model.PhaseBefore, exitCode: 1, want: outcomeError},
		{name: "inverted unmatched after exit is error", recipe: zeroBefore, phase: model.PhaseAfter, exitCode: 1, want: outcomeError},

		// Equal expected codes are ambiguous and rejected by recipe validation;
		// ClassifyRun keeps the documented first-match order.
		{name: "equal expected codes keep before first-match order", recipe: equalCodes, phase: model.PhaseBefore, exitCode: 3, want: outcomeSignal},
		{name: "equal expected codes keep after first-match order", recipe: equalCodes, phase: model.PhaseAfter, exitCode: 3, want: outcomeNoSignal},
		{name: "equal expected codes unmatched exit is error", recipe: equalCodes, phase: model.PhaseBefore, exitCode: 4, want: outcomeError},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyRun(tc.recipe, tc.phase, tc.exitCode, tc.timedOut)
			if got != tc.want {
				t.Errorf("ClassifyRun(phase=%q, exitCode=%d, timedOut=%v) = %q, want %q", tc.phase, tc.exitCode, tc.timedOut, got, tc.want)
			}
		})
	}
}

// classifiedRuns builds n runs for one phase using ClassifyRun, so the
// classification output drives Evaluate exactly as it does in the application.
func classifiedRuns(t *testing.T, recipe model.Recipe, phase string, exitCode int, timedOut bool, n int) []model.Run {
	t.Helper()
	runs := make([]model.Run, n)
	outcome := ClassifyRun(recipe, phase, exitCode, timedOut)
	for i := range runs {
		runs[i] = model.Run{
			Phase:    phase,
			Index:    i + 1,
			ExitCode: exitCode,
			Outcome:  outcome,
		}
	}
	return runs
}

// TestClassifyRunFeedsEvaluate checks the classification-to-verdict contract
// end to end: exit codes, timeouts and phase determine the recorded outcomes,
// and Evaluate consumes those outcomes without re-deriving them.
func TestClassifyRunFeedsEvaluate(t *testing.T) {
	recipe := testRecipe()

	tests := []struct {
		name            string
		beforeCode      int
		beforeTimedOut  bool
		afterCode       int
		afterTimedOut   bool
		patchRequested  bool
		wantVerdict     string
		wantPatchCheck  bool
		wantPatchPassed bool
	}{
		{
			name: "before signal and clean after passes patch", beforeCode: 1, afterCode: 0,
			patchRequested: true, wantVerdict: model.VerdictReproduced, wantPatchCheck: true, wantPatchPassed: true,
		},
		{
			name: "before signal and still signal does not pass patch", beforeCode: 1, afterCode: 1,
			patchRequested: true, wantVerdict: model.VerdictReproduced, wantPatchCheck: true, wantPatchPassed: false,
		},
		{
			name: "before clean and clean after does not pass patch", beforeCode: 0, afterCode: 0,
			patchRequested: true, wantVerdict: model.VerdictNotReproduced, wantPatchCheck: true, wantPatchPassed: false,
		},
		{
			name: "before clean and after signal still does not pass patch", beforeCode: 0, afterCode: 1,
			patchRequested: true, wantVerdict: model.VerdictNotReproduced, wantPatchCheck: true, wantPatchPassed: false,
		},
		{
			name: "unexpected before exit is inconclusive", beforeCode: 2, afterCode: 0,
			patchRequested: true, wantVerdict: model.VerdictInconclusive, wantPatchCheck: true, wantPatchPassed: false,
		},
		{
			name: "unexpected after exit keeps reproduction but fails patch", beforeCode: 1, afterCode: 2,
			patchRequested: true, wantVerdict: model.VerdictReproduced, wantPatchCheck: true, wantPatchPassed: false,
		},
		{
			name: "before timeout is inconclusive", beforeCode: -1, beforeTimedOut: true, afterCode: 0,
			patchRequested: true, wantVerdict: model.VerdictInconclusive, wantPatchCheck: true, wantPatchPassed: false,
		},
		{
			name: "after timeout keeps reproduction but fails patch", beforeCode: 1, afterCode: -1, afterTimedOut: true,
			patchRequested: true, wantVerdict: model.VerdictReproduced, wantPatchCheck: true, wantPatchPassed: false,
		},
		{
			name: "after timeout with before clean is not reproduced", beforeCode: 0, afterCode: -1, afterTimedOut: true,
			patchRequested: true, wantVerdict: model.VerdictNotReproduced, wantPatchCheck: true, wantPatchPassed: false,
		},
		{
			name: "before signal without patch is reproduced", beforeCode: 1, afterCode: 0,
			patchRequested: false, wantVerdict: model.VerdictReproduced,
		},
		{
			name: "before clean without patch is not reproduced", beforeCode: 0, afterCode: 0,
			patchRequested: false, wantVerdict: model.VerdictNotReproduced,
		},
		{
			name: "unexpected before exit without patch is inconclusive", beforeCode: 2, afterCode: 0,
			patchRequested: false, wantVerdict: model.VerdictInconclusive,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := Input{
				Recipe:         recipe,
				PatchRequested: tc.patchRequested,
				Before:         classifiedRuns(t, recipe, model.PhaseBefore, tc.beforeCode, tc.beforeTimedOut, recipe.RunsPerPhase),
			}
			if tc.patchRequested {
				in.After = classifiedRuns(t, recipe, model.PhaseAfter, tc.afterCode, tc.afterTimedOut, recipe.RunsPerPhase)
			}

			got := Evaluate(in)
			if got.Verdict != tc.wantVerdict {
				t.Errorf("Verdict = %q, want %q; reasons=%q", got.Verdict, tc.wantVerdict, got.Reasons)
			}
			if tc.wantPatchCheck != (got.PatchCheck != nil) {
				t.Fatalf("PatchCheck present = %v, want %v", got.PatchCheck != nil, tc.wantPatchCheck)
			}
			if got.PatchCheck != nil && got.PatchCheck.Passed != tc.wantPatchPassed {
				t.Errorf("PatchCheck.Passed = %v, want %v; note=%q", got.PatchCheck.Passed, tc.wantPatchPassed, got.PatchCheck.Note)
			}
			if got.PatchCheck != nil && !got.PatchCheck.Evaluated {
				t.Errorf("PatchCheck.Evaluated = false, want true for a recorded patch check")
			}
		})
	}
}
