package verifier

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"proofgate/internal/model"
)

// allOutcomeValues covers the four known outcomes plus two unknown values
// (a non-empty string and the empty string).
var allOutcomeValues = []string{
	outcomeSignal,
	outcomeNoSignal,
	outcomeTimeout,
	outcomeError,
	outcomeUnknown,
	outcomeEmpty,
}

// TestEvaluatePatchInvariantsExhaustive enumerates every two-run before/after
// outcome combination with a patch requested. For all 6^4 inputs it checks the
// verdict mapping and the central safety property: a patch can only be Passed
// when the before phase was uniformly vulnerable and the after phase was
// uniformly clean, i.e. when the outcome actually changed.
func TestEvaluatePatchInvariantsExhaustive(t *testing.T) {
	recipe := recipeWithRuns(2)
	cases := 0

	for _, b0 := range allOutcomeValues {
		for _, b1 := range allOutcomeValues {
			for _, a0 := range allOutcomeValues {
				for _, a1 := range allOutcomeValues {
					cases++

					beforeVals := []string{b0, b1}
					afterVals := []string{a0, a1}
					in := Input{
						Recipe:         recipe,
						PatchRequested: true,
						Before:         beforeRuns(beforeVals...),
						After:          afterRuns(afterVals...),
					}

					got := Evaluate(in)

					beforeAllSignal := b0 == outcomeSignal && b1 == outcomeSignal
					beforeAllClean := b0 == outcomeNoSignal && b1 == outcomeNoSignal
					afterAllClean := a0 == outcomeNoSignal && a1 == outcomeNoSignal

					wantVerdict := model.VerdictInconclusive
					switch {
					case beforeAllSignal:
						wantVerdict = model.VerdictReproduced
					case beforeAllClean:
						wantVerdict = model.VerdictNotReproduced
					}
					if got.Verdict != wantVerdict {
						t.Fatalf("before=%v after=%v: Verdict = %q, want %q; reasons=%q", beforeVals, afterVals, got.Verdict, wantVerdict, got.Reasons)
					}

					if got.PatchCheck == nil {
						t.Fatalf("before=%v after=%v: PatchCheck = nil for a complete requested patch check", beforeVals, afterVals)
					}
					pc := got.PatchCheck
					if !pc.Evaluated {
						t.Errorf("before=%v after=%v: PatchCheck.Evaluated = false, want true", beforeVals, afterVals)
					}
					wantPassed := beforeAllSignal && afterAllClean
					if pc.Passed != wantPassed {
						t.Errorf("before=%v after=%v: PatchCheck.Passed = %v, want %v; note=%q", beforeVals, afterVals, pc.Passed, wantPassed, pc.Note)
					}
					if pc.Passed && !(beforeAllSignal && afterAllClean) {
						t.Errorf("before=%v after=%v: patch passed without the outcome changing from all-signal to all-clean", beforeVals, afterVals)
					}
					if pc.Passed && got.Verdict != model.VerdictReproduced {
						t.Errorf("before=%v after=%v: Passed patch check with verdict %q", beforeVals, afterVals, got.Verdict)
					}
					if beforeAllClean && pc.Passed {
						t.Errorf("before=%v after=%v: patch passed although the base behavior was not reproduced", beforeVals, afterVals)
					}
					if pc.BaseCommit != "" || pc.HeadCommit != "" {
						t.Errorf("before=%v after=%v: BaseCommit/HeadCommit must be left for the app to fill, got %q/%q", beforeVals, afterVals, pc.BaseCommit, pc.HeadCommit)
					}

					checkTextList(t, "Reasons", got.Reasons, 1)
					checkTextList(t, "PatchCheck.Note", []string{pc.Note}, 1)

					lim := Limitations(got)
					checkTextList(t, "Limitations", lim, 2)
					containsAll(t, "Limitations", lim, generalLimitations)

					if again := Evaluate(in); !reflect.DeepEqual(got, again) {
						t.Errorf("before=%v after=%v: Evaluate is not deterministic", beforeVals, afterVals)
					}
				}
			}
		}
	}

	if want := len(allOutcomeValues) * len(allOutcomeValues) * len(allOutcomeValues) * len(allOutcomeValues); cases != want {
		t.Fatalf("enumerated %d cases, want %d", cases, want)
	}
}

// TestEvaluateNoPatchInvariantsExhaustive checks that without a patch request
// PatchCheck is always nil, the verdict depends only on the before phase, and
// supplied after runs are ignored rather than silently folded into the verdict.
func TestEvaluateNoPatchInvariantsExhaustive(t *testing.T) {
	recipe := recipeWithRuns(2)
	afterVariants := [][]string{
		nil,
		{outcomeNoSignal, outcomeNoSignal},
		{outcomeSignal, outcomeSignal},
		{outcomeTimeout, outcomeError},
	}
	cases := 0

	for _, b0 := range allOutcomeValues {
		for _, b1 := range allOutcomeValues {
			for _, afterVals := range afterVariants {
				cases++
				in := Input{
					Recipe:         recipe,
					PatchRequested: false,
					Before:         beforeRuns(b0, b1),
				}
				if afterVals != nil {
					in.After = afterRuns(afterVals...)
				}

				got := Evaluate(in)
				if got.PatchCheck != nil {
					t.Errorf("before=[%s %s] after=%v: PatchCheck = %+v, want nil when no patch was requested", b0, b1, afterVals, got.PatchCheck)
				}

				beforeAllSignal := b0 == outcomeSignal && b1 == outcomeSignal
				beforeAllClean := b0 == outcomeNoSignal && b1 == outcomeNoSignal
				wantVerdict := model.VerdictInconclusive
				switch {
				case beforeAllSignal:
					wantVerdict = model.VerdictReproduced
				case beforeAllClean:
					wantVerdict = model.VerdictNotReproduced
				}
				if got.Verdict != wantVerdict {
					t.Errorf("before=[%s %s] after=%v: Verdict = %q, want %q; reasons=%q", b0, b1, afterVals, got.Verdict, wantVerdict, got.Reasons)
				}

				checkTextList(t, "Reasons", got.Reasons, 1)
				lim := Limitations(got)
				checkTextList(t, "Limitations", lim, 2)
				containsAll(t, "Limitations", lim, generalLimitations)

				if again := Evaluate(in); !reflect.DeepEqual(got, again) {
					t.Errorf("before=[%s %s] after=%v: Evaluate is not deterministic", b0, b1, afterVals)
				}
			}
		}
	}

	if want := len(allOutcomeValues) * len(allOutcomeValues) * len(afterVariants); cases != want {
		t.Fatalf("enumerated %d cases, want %d", cases, want)
	}
}

// TestPatchPassRequiresChangedOutcome is the focused PG-105 acceptance test:
// for every before/after combination built only from signal and no-signal
// outcomes, the patch passes exactly when the before phase was all-signal and
// the after phase was all-clean. A patch that does not change the outcome
// (all-signal -> all-signal, all-clean -> all-clean) can never pass.
func TestPatchPassRequiresChangedOutcome(t *testing.T) {
	recipe := testRecipe()
	outcomes := []string{outcomeSignal, outcomeNoSignal}
	cases := 0

	for _, b0 := range outcomes {
		for _, b1 := range outcomes {
			for _, b2 := range outcomes {
				for _, a0 := range outcomes {
					for _, a1 := range outcomes {
						for _, a2 := range outcomes {
							cases++

							beforeVals := []string{b0, b1, b2}
							afterVals := []string{a0, a1, a2}
							beforeAllSignal := b0 == outcomeSignal && b1 == outcomeSignal && b2 == outcomeSignal
							beforeAllClean := b0 == outcomeNoSignal && b1 == outcomeNoSignal && b2 == outcomeNoSignal
							afterAllClean := a0 == outcomeNoSignal && a1 == outcomeNoSignal && a2 == outcomeNoSignal

							got := Evaluate(Input{
								Recipe:         recipe,
								PatchRequested: true,
								Before:         beforeRuns(beforeVals...),
								After:          afterRuns(afterVals...),
							})
							if got.PatchCheck == nil {
								t.Fatalf("before=%v after=%v: PatchCheck = nil", beforeVals, afterVals)
							}

							wantPassed := beforeAllSignal && afterAllClean
							if got.PatchCheck.Passed != wantPassed {
								t.Errorf("before=%v after=%v: Passed = %v, want %v; verdict=%q note=%q", beforeVals, afterVals, got.PatchCheck.Passed, wantPassed, got.Verdict, got.PatchCheck.Note)
							}
							if !wantPassed && got.PatchCheck.Passed {
								t.Errorf("before=%v after=%v: patch that did not change the outcome from all-signal to all-clean was marked passed", beforeVals, afterVals)
							}
							if beforeAllClean && got.PatchCheck.Passed {
								t.Errorf("before=%v after=%v: patch passed although the base behavior was not reproduced", beforeVals, afterVals)
							}
						}
					}
				}
			}
		}
	}

	if want := 2 * 2 * 2 * 2 * 2 * 2; cases != want {
		t.Fatalf("enumerated %d cases, want %d", cases, want)
	}
}

// TestEvaluateIncompleteNeverDecides checks that dropping, adding, or
// unconfiguring required runs always yields needs_information with no
// PatchCheck, regardless of what the remaining runs show.
func TestEvaluateIncompleteNeverDecides(t *testing.T) {
	recipe := testRecipe()
	beforeVals := []string{outcomeSignal, outcomeSignal, outcomeSignal}
	afterVals := []string{outcomeNoSignal, outcomeNoSignal, outcomeNoSignal}

	tests := []struct {
		name string
		in   Input
	}{
		{name: "no before runs without patch", in: Input{Recipe: recipe}},
		{name: "one before run without patch", in: Input{Recipe: recipe, Before: beforeRuns(beforeVals[:1]...)}},
		{name: "two before runs without patch", in: Input{Recipe: recipe, Before: beforeRuns(beforeVals[:2]...)}},
		{name: "four before runs without patch", in: Input{Recipe: recipe, Before: beforeRuns(append(append([]string(nil), beforeVals...), outcomeSignal)...)}},
		{name: "no after runs with patch", in: Input{Recipe: recipe, PatchRequested: true, Before: beforeRuns(beforeVals...)}},
		{name: "one after run with patch", in: Input{Recipe: recipe, PatchRequested: true, Before: beforeRuns(beforeVals...), After: afterRuns(afterVals[:1]...)}},
		{name: "two after runs with patch", in: Input{Recipe: recipe, PatchRequested: true, Before: beforeRuns(beforeVals...), After: afterRuns(afterVals[:2]...)}},
		{name: "four after runs with patch", in: Input{Recipe: recipe, PatchRequested: true, Before: beforeRuns(beforeVals...), After: afterRuns(append(append([]string(nil), afterVals...), outcomeNoSignal)...)}},
		{name: "no before runs with patch and clean after", in: Input{Recipe: recipe, PatchRequested: true, After: afterRuns(afterVals...)}},
		{name: "one before run with patch and clean after", in: Input{Recipe: recipe, PatchRequested: true, Before: beforeRuns(beforeVals[:1]...), After: afterRuns(afterVals...)}},
		{name: "two before runs with patch and clean after", in: Input{Recipe: recipe, PatchRequested: true, Before: beforeRuns(beforeVals[:2]...), After: afterRuns(afterVals...)}},
		{name: "zero runs per phase", in: Input{Recipe: recipeWithRuns(0), PatchRequested: true, Before: beforeRuns(beforeVals...), After: afterRuns(afterVals...)}},
		{name: "negative runs per phase", in: Input{Recipe: recipeWithRuns(-3), PatchRequested: true, Before: beforeRuns(beforeVals...), After: afterRuns(afterVals...)}},
		{name: "all clean before with missing after", in: Input{Recipe: recipe, PatchRequested: true, Before: beforeRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal)}},
		{name: "all timeout before with short before phase", in: Input{Recipe: recipe, Before: beforeRuns(outcomeTimeout, outcomeTimeout)}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Evaluate(tc.in)
			if got.Verdict != model.VerdictNeedsInformation {
				t.Errorf("Verdict = %q, want %q; reasons=%q", got.Verdict, model.VerdictNeedsInformation, got.Reasons)
			}
			if got.PatchCheck != nil {
				t.Errorf("PatchCheck = %+v, want nil for needs_information", got.PatchCheck)
			}
			checkTextList(t, "Reasons", got.Reasons, 2)
			containsAll(t, "Reasons", got.Reasons, []string{"Verdict needs_information"})
		})
	}
}

// TestAfterStateFailsClosed covers the defensive branches that Evaluate cannot
// reach with count-validated runs. An empty or otherwise unrecognized after
// tally must never be treated as clean, and the patch text builders must fail
// closed rather than emit a passing note.
func TestAfterStateFailsClosed(t *testing.T) {
	empty := assessAfter(nil)
	if got := empty.state(); got != afterUnrecognized {
		t.Errorf("assessAfter(nil).state() = %v, want afterUnrecognized", got)
	}
	if empty.allClean() {
		t.Error("assessAfter(nil).allClean() = true, want false")
	}

	// No valid outcome partition can leave total nonzero with every bucket
	// zero; construct it directly to exercise the default branch.
	impossible := afterResult{counts: outcomeCounts{total: 3}}
	if got := impossible.state(); got != afterUnrecognized {
		t.Errorf("impossible tally state() = %v, want afterUnrecognized", got)
	}
	if impossible.allClean() {
		t.Error("impossible tally allClean() = true, want false")
	}

	reproNote, reproReasons := reproducedPatchAssessment(nil, impossible)
	containsAll(t, "reproduced fallback note", []string{reproNote}, []string{"Patch check did not pass", "did not establish"})
	checkTextList(t, "reproduced fallback note", []string{reproNote}, 1)
	checkTextList(t, "reproduced fallback reasons", reproReasons, 1)
	containsAll(t, "reproduced fallback reasons", reproReasons, []string{"Patch check did not pass", "0 vulnerable_signal, 0 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown"})

	notReproNote, notReproReasons := notReproducedPatchAssessment(nil, impossible)
	containsAll(t, "not-reproduced fallback note", []string{notReproNote}, []string{"Patch check did not pass", "never marked as passed"})
	checkTextList(t, "not-reproduced fallback note", []string{notReproNote}, 1)
	checkTextList(t, "not-reproduced fallback reasons", notReproReasons, 1)
	containsAll(t, "not-reproduced fallback reasons", notReproReasons, []string{"Patch check did not pass", "0 vulnerable_signal, 0 no_vulnerable_signal, 0 timeout, 0 error, 0 unknown"})
}

// TestEvaluateIgnoresTimingAndLogFields proves that timings, timestamps, signal
// text and log data do not influence the verdict text. Two inputs with the
// same outcomes but wildly different clock/log data must produce identical
// Outcomes, keeping bundle identity stable.
func TestEvaluateIgnoresTimingAndLogFields(t *testing.T) {
	build := func(variant int, patch bool) Input {
		before := beforeRuns(outcomeSignal, outcomeSignal, outcomeSignal)
		after := afterRuns(outcomeNoSignal, outcomeNoSignal, outcomeNoSignal)
		for i := range before {
			before[i].DurationMS = int64((variant + 1) * (i + 1) * 987654)
			before[i].StartedAt = fmt.Sprintf("202%d-06-0%dT1%d:2%d:3%dZ", variant, i+1, variant, i, variant)
			before[i].Signal = fmt.Sprintf("signal variant %d run %d", variant, i+1)
			before[i].LogExcerpt = strings.Repeat("log line ", variant+1)
			before[i].LogSHA256 = strings.Repeat(fmt.Sprintf("%d", variant), 64)
		}
		for i := range after {
			after[i].DurationMS = int64((variant + 1) * (i + 7) * 123456)
			after[i].StartedAt = fmt.Sprintf("202%d-12-3%dT2%d:4%d:5%dZ", variant, i, variant, i, variant)
			after[i].Signal = fmt.Sprintf("after signal variant %d run %d", variant, i+1)
			after[i].LogExcerpt = strings.Repeat("after log line ", variant+1)
			after[i].LogSHA256 = strings.Repeat(fmt.Sprintf("%d", (variant+1)%10), 64)
		}
		in := Input{Recipe: testRecipe(), PatchRequested: patch, Before: before}
		if patch {
			in.After = after
		}
		return in
	}

	for _, patch := range []bool{false, true} {
		name := "without patch"
		if patch {
			name = "with patch"
		}
		t.Run(name, func(t *testing.T) {
			a := Evaluate(build(0, patch))
			b := Evaluate(build(7, patch))
			if !reflect.DeepEqual(a, b) {
				t.Errorf("Outcome depends on timing/log data:\nfirst  = %+v\nsecond = %+v", a, b)
			}
			checkTextList(t, "Reasons", a.Reasons, 1)
			if a.PatchCheck != nil {
				checkTextList(t, "PatchCheck.Note", []string{a.PatchCheck.Note}, 1)
			}
		})
	}
}
