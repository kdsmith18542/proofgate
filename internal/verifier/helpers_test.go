package verifier

import (
	"regexp"
	"strings"
	"testing"

	"proofgate/internal/model"
)

// Outcome shorthands used to keep the test tables readable. outcomeUnknown
// and outcomeEmpty are deliberately not model constants: they exercise the
// "unknown outcome" branch of the verdict engine.
const (
	outcomeSignal   = model.OutcomeVulnerableSignal
	outcomeNoSignal = model.OutcomeNoVulnerableSignal
	outcomeTimeout  = model.OutcomeTimeout
	outcomeError    = model.OutcomeError
	outcomeUnknown  = "flaky"
	outcomeEmpty    = ""
)

// testRecipe is a conventional fails-before/passes-after recipe: exit 1 means
// the vulnerable signal in the before phase, exit 0 means clean in the after
// phase.
func testRecipe() model.Recipe {
	return model.Recipe{
		Type:                   model.RecipeShell,
		Command:                []string{"sh", "./repro/run.sh"},
		RunsPerPhase:           3,
		WorkingDir:             "/workspace",
		ExpectedBeforeExitCode: 1,
		ExpectedAfterExitCode:  0,
	}
}

// recipeWithRuns returns the standard recipe with a different RunsPerPhase.
func recipeWithRuns(n int) model.Recipe {
	r := testRecipe()
	r.RunsPerPhase = n
	return r
}

// exitCodeForOutcome returns a realistic exit code for the standard recipe. It
// is only used to make fixtures look like real recorded runs; Evaluate reads
// Outcome, never ExitCode.
func exitCodeForOutcome(outcome string) int {
	switch outcome {
	case outcomeSignal:
		return 1
	case outcomeNoSignal:
		return 0
	case outcomeTimeout:
		return -1
	default:
		return 2
	}
}

// makeRuns builds n phase runs from the given outcome names, with 1-based
// indexes and the given phase labels.
func makeRuns(phase string, outcomes ...string) []model.Run {
	runs := make([]model.Run, len(outcomes))
	for i, outcome := range outcomes {
		runs[i] = model.Run{
			Phase:      phase,
			Index:      i + 1,
			ExitCode:   exitCodeForOutcome(outcome),
			DurationMS: int64(1000 + i),
			Outcome:    outcome,
			StartedAt:  "2026-01-01T00:00:00Z",
		}
	}
	return runs
}

func beforeRuns(outcomes ...string) []model.Run {
	return makeRuns(model.PhaseBefore, outcomes...)
}

func afterRuns(outcomes ...string) []model.Run {
	return makeRuns(model.PhaseAfter, outcomes...)
}

// withPhase returns a copy of runs with one 0-based position relabelled. It is
// used to build the phase-mismatch fixtures.
func withPhase(runs []model.Run, position int, phase string) []model.Run {
	out := append([]model.Run(nil), runs...)
	out[position].Phase = phase
	return out
}

// wallClockPattern matches dates, clock times and duration units. Verdict
// text must never contain any of these: Reasons, Notes and Limitations have to
// stay stable for identical observations.
var wallClockPattern = regexp.MustCompile(`(?i)\d{4}-\d{2}-\d{2}|\d{2}:\d{2}|\b\d+\s*(?:ms|milliseconds?|seconds?|secs?|minutes?|mins?|hours?|hrs?)\b`)

// bannedTerms are words that would accuse a reporter or a patch author. No
// verifier text may contain them.
var bannedTerms = []string{
	"fraud", "liar", "lying", "fabricat", "bad faith", "abusive", "spam",
	"scam", "dishonest", "accus", "reporter", "hoax", "malicious",
}

func assertNoWallClock(t *testing.T, label, text string) {
	t.Helper()
	if match := wallClockPattern.FindString(text); match != "" {
		t.Errorf("%s contains wall-clock-like text %q: %q", label, match, text)
	}
}

func assertNonAccusatory(t *testing.T, label, text string) {
	t.Helper()
	lower := strings.ToLower(text)
	for _, term := range bannedTerms {
		if strings.Contains(lower, term) {
			t.Errorf("%s contains accusatory term %q: %q", label, term, text)
		}
	}
}

// checkTextList verifies that values has at least min entries and that every
// entry is non-empty, free of wall-clock values and non-accusatory.
func checkTextList(t *testing.T, label string, values []string, min int) {
	t.Helper()
	if len(values) < min {
		t.Errorf("%s has %d entries, want at least %d: %q", label, len(values), min, values)
	}
	for i, value := range values {
		if strings.TrimSpace(value) == "" {
			t.Errorf("%s[%d] is empty", label, i)
		}
		assertNoWallClock(t, label, value)
		assertNonAccusatory(t, label, value)
	}
}

// containsAll fails unless every want appears in at least one entry of values.
func containsAll(t *testing.T, label string, values []string, wants []string) {
	t.Helper()
	for _, want := range wants {
		found := false
		for _, value := range values {
			if strings.Contains(value, want) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s do not contain %q; got %q", label, want, values)
		}
	}
}

// absentAll fails if any forbid appears in any entry of values.
func absentAll(t *testing.T, label string, values []string, forbid []string) {
	t.Helper()
	for _, term := range forbid {
		for _, value := range values {
			if strings.Contains(value, term) {
				t.Errorf("%s must not contain %q; got %q", label, term, value)
			}
		}
	}
}

// generalLimitations are the three statements every Limitations result must
// include, regardless of verdict or patch state.
var generalLimitations = []string{
	"only the conditions recorded in this bundle",
	"does not by itself establish exploitability in every deployment",
	"not a guarantee that no other vulnerability exists",
}
