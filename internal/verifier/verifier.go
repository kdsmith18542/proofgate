package verifier

import (
	"fmt"

	"proofgate/internal/model"
)

// Input is the complete input to a verdict evaluation: the normalized recipe,
// whether the caller requests a patch check, and the runs recorded for the
// before and after phases.
type Input struct {
	Recipe         model.Recipe
	PatchRequested bool
	Before         []model.Run
	After          []model.Run
}

// Outcome is the deterministic result of Evaluate. Verdict is one of the
// model.Verdict* constants. PatchCheck is nil when no patch check applies.
// Reasons explain the verdict, including the observed outcome counts.
type Outcome struct {
	Verdict    string
	PatchCheck *model.PatchCheck
	Reasons    []string
}

// ClassifyRun maps one recorded execution to a model.Outcome* value.
//
// timedOut takes precedence over both the exit code and the phase. Otherwise
// the phase decides which expected exit code means "vulnerable signal": in the
// "before" phase it is recipe.ExpectedBeforeExitCode and in the "after" phase
// it is recipe.ExpectedAfterExitCode. An exit code that matches neither
// expectation, or any phase other than model.PhaseBefore and model.PhaseAfter,
// yields model.OutcomeError. Infrastructure failures that prevent a run from
// starting should be recorded as model.OutcomeError by the caller directly.
//
// The two expected codes are compared in the documented order; equal expected
// codes make a recipe ambiguous and are rejected during recipe validation.
func ClassifyRun(recipe model.Recipe, phase string, exitCode int, timedOut bool) string {
	if timedOut {
		return model.OutcomeTimeout
	}
	switch phase {
	case model.PhaseBefore:
		if exitCode == recipe.ExpectedBeforeExitCode {
			return model.OutcomeVulnerableSignal
		}
		if exitCode == recipe.ExpectedAfterExitCode {
			return model.OutcomeNoVulnerableSignal
		}
	case model.PhaseAfter:
		if exitCode == recipe.ExpectedAfterExitCode {
			return model.OutcomeNoVulnerableSignal
		}
		if exitCode == recipe.ExpectedBeforeExitCode {
			return model.OutcomeVulnerableSignal
		}
	}
	return model.OutcomeError
}

// Evaluate applies the PG-105 verdict rules to in. It is pure and
// deterministic; see the package documentation for the full rule order and
// the handling of incomplete, inconsistent, timed-out and conflicting runs.
func Evaluate(in Input) Outcome {
	if reasons := incompleteReasons(in); len(reasons) > 0 {
		reasons = append(reasons, "Verdict needs_information: the recorded runs do not satisfy the recipe's run requirements, so no conclusion is drawn about the vulnerability claim or any patch.")
		return Outcome{Verdict: model.VerdictNeedsInformation, Reasons: reasons}
	}

	n := len(in.Before)
	before := countOutcomes(in.Before)

	if len(mismatchedPhasePositions(in.Before, model.PhaseBefore)) > 0 || before.incomplete() || before.conflict() {
		reasons := inconclusiveBeforeReasons(in.Before, before)
		var patch *model.PatchCheck
		if in.PatchRequested {
			after := assessAfter(in.After)
			note, patchReasons := inconclusivePatchAssessment(in.After, after)
			patch = &model.PatchCheck{Evaluated: true, Passed: false, Note: note}
			reasons = append(reasons, patchReasons...)
		}
		return Outcome{Verdict: model.VerdictInconclusive, PatchCheck: patch, Reasons: reasons}
	}

	if before.vulnerable == n {
		reasons := []string{
			fmt.Sprintf("All %d before runs produced the vulnerable signal: %s.", n, before.countsText()),
		}
		if !in.PatchRequested {
			return Outcome{Verdict: model.VerdictReproduced, Reasons: reasons}
		}
		after := assessAfter(in.After)
		note, patchReasons := reproducedPatchAssessment(in.After, after)
		reasons = append(reasons, patchReasons...)
		return Outcome{
			Verdict:    model.VerdictReproduced,
			PatchCheck: &model.PatchCheck{Evaluated: true, Passed: after.allClean(), Note: note},
			Reasons:    reasons,
		}
	}

	// No incomplete, unknown or conflicting before runs remain and not every
	// run was a signal, so every before run is no_vulnerable_signal.
	reasons := []string{
		fmt.Sprintf("No before run produced the vulnerable signal: %s.", before.countsText()),
	}
	if !in.PatchRequested {
		return Outcome{Verdict: model.VerdictNotReproduced, Reasons: reasons}
	}
	after := assessAfter(in.After)
	note, patchReasons := notReproducedPatchAssessment(in.After, after)
	reasons = append(reasons, patchReasons...)
	return Outcome{
		Verdict:    model.VerdictNotReproduced,
		PatchCheck: &model.PatchCheck{Evaluated: true, Passed: false, Note: note},
		Reasons:    reasons,
	}
}

// Limitations returns the mandatory scope statements for outcome. It always
// returns at least two non-empty, deterministic statements: the general limits
// of any verification, a verdict-specific statement, and a patch-specific
// statement whenever outcome.PatchCheck is non-nil. No statement includes
// wall-clock values or accuses a reporter.
func Limitations(outcome Outcome) []string {
	statements := []string{
		"This verification covers only the conditions recorded in this bundle (repository revision, recipe, environment, and limits); behavior may differ in other deployments or configurations.",
		"Reproduction under these conditions does not by itself establish exploitability in every deployment.",
		"The verdict is a reproducibility result, not a guarantee that no other vulnerability exists.",
	}

	switch outcome.Verdict {
	case model.VerdictReproduced:
		statements = append(statements, "A reproduced verdict confirms only the observed behavior under the recorded recipe and conditions; it does not establish the full scope, severity, or impact of the issue.")
	case model.VerdictNotReproduced:
		statements = append(statements, "not_reproduced does not mean the report is false; it only means the vulnerable signal was not observed under these recorded conditions.")
	case model.VerdictNeedsInformation:
		statements = append(statements, "With needs_information, no conclusion can be drawn about whether the vulnerability exists or whether a patch addresses it; the recorded inputs were not sufficient to complete a valid verification.")
	case model.VerdictInconclusive:
		statements = append(statements, "With inconclusive, no conclusion can be drawn about whether the vulnerability exists or whether a patch addresses it; the runs did not produce a complete, consistent result.")
	default:
		statements = append(statements, "No conclusion can be drawn because the verdict is not one of the recognized ProofGate verdicts.")
	}

	if pc := outcome.PatchCheck; pc != nil {
		switch {
		case pc.Passed && (!pc.Evaluated || outcome.Verdict != model.VerdictReproduced):
			statements = append(statements, "The recorded patch check is marked as passed, but a patch is only credited when the vulnerable signal was reproduced in the before runs and the after runs were clean; treat this patch result as unverified.")
		case pc.Passed:
			statements = append(statements, "The patch check passed only under the recorded conditions: the patched revision did not produce the observed signal in the after runs, which does not prove the patch is complete, safe, or effective for other inputs.")
		case !pc.Evaluated:
			statements = append(statements, "The candidate patch was not evaluated; no conclusion is drawn about whether it fixes the reported behavior.")
		case outcome.Verdict == model.VerdictNotReproduced:
			statements = append(statements, "The patch check was not marked as passed because the vulnerable signal was not reproduced in the before runs; this says nothing about whether the patch is effective.")
		case outcome.Verdict == model.VerdictInconclusive || outcome.Verdict == model.VerdictNeedsInformation:
			statements = append(statements, "The patch check was not marked as passed because there was no valid reproduced-before and clean-after comparison; this says nothing about whether the patch is effective.")
		default:
			statements = append(statements, "The patch check did not pass: the after runs did not show that the patched revision removed the observed signal; this does not prove that the patch is ineffective in general.")
		}
	}

	return statements
}

// incompleteReasons reports every reason the Input cannot be evaluated without
// skipping or inventing executions. An empty result means the run counts are
// complete and consistent with the recipe.
func incompleteReasons(in Input) []string {
	var reasons []string
	required := in.Recipe.RunsPerPhase

	if required <= 0 {
		reasons = append(reasons, fmt.Sprintf("Recipe runs_per_phase is %d; a positive runs_per_phase is required to evaluate the recipe.", required))
	}

	switch {
	case len(in.Before) == 0:
		if required > 0 {
			reasons = append(reasons, fmt.Sprintf("No before runs were recorded: 0 of %d required before runs are present.", required))
		} else {
			reasons = append(reasons, "No before runs were recorded.")
		}
	case required > 0 && len(in.Before) != required:
		reasons = append(reasons, fmt.Sprintf("Before run count does not match the recipe: %d recorded, %d required.", len(in.Before), required))
	}

	if in.PatchRequested {
		switch {
		case len(in.After) == 0:
			if required > 0 {
				reasons = append(reasons, fmt.Sprintf("Patch check was requested but no after runs were recorded: 0 of %d required after runs are present.", required))
			} else {
				reasons = append(reasons, "Patch check was requested but no after runs were recorded.")
			}
		case required > 0 && len(in.After) != required:
			reasons = append(reasons, fmt.Sprintf("After run count does not match the recipe for the requested patch check: %d recorded, %d required.", len(in.After), required))
		}
	}

	return reasons
}

// outcomeCounts tallies the observed per-run outcomes for one phase.
type outcomeCounts struct {
	vulnerable   int
	noVulnerable int
	timeout      int
	error        int
	unknown      int
	total        int
}

func countOutcomes(runs []model.Run) outcomeCounts {
	c := outcomeCounts{total: len(runs)}
	for _, run := range runs {
		switch run.Outcome {
		case model.OutcomeVulnerableSignal:
			c.vulnerable++
		case model.OutcomeNoVulnerableSignal:
			c.noVulnerable++
		case model.OutcomeTimeout:
			c.timeout++
		case model.OutcomeError:
			c.error++
		default:
			c.unknown++
		}
	}
	return c
}

// incomplete reports whether any run was a timeout, an error, or an unknown
// outcome, none of which can establish whether the signal is reproducible.
func (c outcomeCounts) incomplete() bool {
	return c.timeout+c.error+c.unknown > 0
}

// conflict reports whether both a vulnerable signal and its absence were
// observed in the same phase.
func (c outcomeCounts) conflict() bool {
	return c.vulnerable > 0 && c.noVulnerable > 0
}

// countsText renders all five outcome buckets. It is the single place where
// count wording is defined so Reasons and Notes stay consistent.
func (c outcomeCounts) countsText() string {
	return fmt.Sprintf("%d vulnerable_signal, %d no_vulnerable_signal, %d timeout, %d error, %d unknown",
		c.vulnerable, c.noVulnerable, c.timeout, c.error, c.unknown)
}

// mismatchedPhasePositions returns the 1-based positions of runs whose
// recorded Phase differs from want.
func mismatchedPhasePositions(runs []model.Run, want string) []int {
	var positions []int
	for i, run := range runs {
		if run.Phase != want {
			positions = append(positions, i+1)
		}
	}
	return positions
}

// phaseMismatchReason explains, deterministically, why a slice of run records
// cannot be treated as the phase the caller placed it in. It returns "" when
// every record carries the expected phase label.
func phaseMismatchReason(inputName string, runs []model.Run, want string) string {
	bad := mismatchedPhasePositions(runs, want)
	if len(bad) == 0 {
		return ""
	}
	return fmt.Sprintf("The %s input is inconsistent: %d of %d records have a phase label other than %q (first mismatch at record %d, labelled %q).",
		inputName, len(bad), len(runs), want, bad[0], runs[bad[0]-1].Phase)
}

// inconclusiveBeforeReasons explains why the before phase cannot decide a
// verdict. It always includes the outcome counts.
func inconclusiveBeforeReasons(runs []model.Run, c outcomeCounts) []string {
	var reasons []string
	if r := phaseMismatchReason("before", runs, model.PhaseBefore); r != "" {
		reasons = append(reasons, r)
	}
	if c.incomplete() {
		reasons = append(reasons, fmt.Sprintf("At least one before run did not yield a usable outcome: %d timeout, %d error, %d unknown.", c.timeout, c.error, c.unknown))
	}
	if c.conflict() {
		reasons = append(reasons, fmt.Sprintf("The before runs conflict: %d vulnerable_signal and %d no_vulnerable_signal were observed.", c.vulnerable, c.noVulnerable))
	}
	reasons = append(reasons, fmt.Sprintf("Before run outcomes (%d runs): %s.", c.total, c.countsText()))
	reasons = append(reasons, "Verdict inconclusive: the before phase did not produce a clean, consistent outcome, so no conclusion is drawn about whether the vulnerability exists.")
	return reasons
}

// afterState classifies the outcome of a requested patch phase.
type afterState int

const (
	// afterAllClean: every after run produced no_vulnerable_signal and every
	// record carries the "after" label. This is the only passing state.
	afterAllClean afterState = iota
	// afterAllVulnerable: every after run still produced the signal.
	afterAllVulnerable
	// afterConflicting: after runs disagree between signal and no signal,
	// with no timeout, error or unknown outcome.
	afterConflicting
	// afterIncomplete: at least one after run timed out, errored or had an
	// unknown outcome, and there is no signal/no-signal conflict.
	afterIncomplete
	// afterIncompleteAndConflicting: both an unusable run and a
	// signal/no-signal disagreement occurred.
	afterIncompleteAndConflicting
	// afterInconsistentRecords: at least one after record is labelled with a
	// phase other than "after"; the comparison is invalid even if the
	// recorded outcomes look clean.
	afterInconsistentRecords
	// afterUnrecognized is a defensive fallback; Evaluate never assesses an
	// empty after slice so it should be unreachable.
	afterUnrecognized
)

// afterResult holds the tallies and phase-label check for the after phase.
type afterResult struct {
	counts   outcomeCounts
	phaseBad []int
}

func assessAfter(runs []model.Run) afterResult {
	return afterResult{
		counts:   countOutcomes(runs),
		phaseBad: mismatchedPhasePositions(runs, model.PhaseAfter),
	}
}

// state classifies the after phase, failing closed to afterUnrecognized for
// any tally it does not recognize.
func (a afterResult) state() afterState {
	if len(a.phaseBad) > 0 {
		return afterInconsistentRecords
	}
	c := a.counts
	switch {
	case c.total == 0:
		return afterUnrecognized
	case c.noVulnerable == c.total:
		return afterAllClean
	case c.vulnerable == c.total:
		return afterAllVulnerable
	case c.incomplete() && c.conflict():
		return afterIncompleteAndConflicting
	case c.incomplete():
		return afterIncomplete
	case c.conflict():
		return afterConflicting
	default:
		return afterUnrecognized
	}
}

// allClean reports whether the after phase is the only state that can pass a
// patch check: a consistent "after" phase in which every run produced
// no_vulnerable_signal.
func (a afterResult) allClean() bool {
	return a.state() == afterAllClean
}

// reproducedPatchAssessment builds the PatchCheck Note and additional Reasons
// for a reproduced before phase, given the assessed after phase.
func reproducedPatchAssessment(runs []model.Run, a afterResult) (note string, reasons []string) {
	if r := phaseMismatchReason("after", runs, model.PhaseAfter); r != "" {
		reasons = append(reasons, r)
	}
	c := a.counts
	switch a.state() {
	case afterAllClean:
		note = fmt.Sprintf("Patch check passed: the patched revision did not produce the vulnerable signal in any of the %d after runs.", c.total)
		reasons = append(reasons, fmt.Sprintf("Patch check passed: all %d after runs produced no vulnerable signal: %s.", c.total, c.countsText()))
	case afterAllVulnerable:
		note = fmt.Sprintf("Patch check did not pass: all %d after runs still produced the vulnerable signal, so the patched revision did not change the observed outcome.", c.total)
		reasons = append(reasons, fmt.Sprintf("Patch check did not pass: all %d after runs still produced the vulnerable signal: %s.", c.total, c.countsText()))
	case afterConflicting:
		note = fmt.Sprintf("Patch check did not pass: the after runs conflicted (%s), so the patched revision's behavior was not consistent.", c.countsText())
		reasons = append(reasons, fmt.Sprintf("Patch check did not pass: the after runs conflicted: %s.", c.countsText()))
	case afterIncomplete:
		note = fmt.Sprintf("Patch check did not pass: the after comparison is incomplete (%s), so the patched revision was not shown to remove the signal.", c.countsText())
		reasons = append(reasons, fmt.Sprintf("Patch check did not pass: the after comparison is incomplete: %s.", c.countsText()))
	case afterIncompleteAndConflicting:
		note = fmt.Sprintf("Patch check did not pass: the after comparison is incomplete and conflicting (%s), so the patched revision was not shown to remove the signal.", c.countsText())
		reasons = append(reasons, fmt.Sprintf("Patch check did not pass: the after comparison is incomplete and conflicting: %s.", c.countsText()))
	case afterInconsistentRecords:
		note = fmt.Sprintf("Patch check did not pass: the after run records are not labelled consistently as the %q phase, so the comparison is invalid (%s).", model.PhaseAfter, c.countsText())
		reasons = append(reasons, fmt.Sprintf("Patch check did not pass: the after run records are inconsistent, so the comparison is invalid: %s.", c.countsText()))
	default:
		note = fmt.Sprintf("Patch check did not pass: the after runs did not establish that the patched revision removed the vulnerable signal (%s).", c.countsText())
		reasons = append(reasons, fmt.Sprintf("Patch check did not pass: the after runs did not establish that the patched revision removed the vulnerable signal: %s.", c.countsText()))
	}
	return note, reasons
}

// notReproducedPatchAssessment builds the PatchCheck Note and additional
// Reasons when a patch was requested but the before phase never reproduced the
// vulnerable signal. The patch is never passed in this case.
func notReproducedPatchAssessment(runs []model.Run, a afterResult) (note string, reasons []string) {
	if r := phaseMismatchReason("after", runs, model.PhaseAfter); r != "" {
		reasons = append(reasons, r)
	}
	c := a.counts
	switch a.state() {
	case afterAllClean:
		note = fmt.Sprintf("Patch check did not pass: the before runs did not reproduce the vulnerable signal, so there was no reproduced behavior for the patch to remove, even though all %d after runs produced no vulnerable signal.", c.total)
	case afterAllVulnerable:
		note = fmt.Sprintf("Patch check did not pass: the before runs did not reproduce the vulnerable signal, and all %d after runs produced vulnerable_signal; a patch is never marked as passed when the base behavior was not reproduced.", c.total)
	case afterConflicting:
		note = fmt.Sprintf("Patch check did not pass: the before runs did not reproduce the vulnerable signal, and the after runs conflicted (%s); a patch is never marked as passed when the base behavior was not reproduced.", c.countsText())
	case afterIncomplete:
		note = fmt.Sprintf("Patch check did not pass: the before runs did not reproduce the vulnerable signal, and the after comparison is incomplete (%s); a patch is never marked as passed when the base behavior was not reproduced.", c.countsText())
	case afterIncompleteAndConflicting:
		note = fmt.Sprintf("Patch check did not pass: the before runs did not reproduce the vulnerable signal, and the after comparison is incomplete and conflicting (%s); a patch is never marked as passed when the base behavior was not reproduced.", c.countsText())
	case afterInconsistentRecords:
		note = fmt.Sprintf("Patch check did not pass: the before runs did not reproduce the vulnerable signal, and the after run records are not labelled consistently as the %q phase, so the comparison is invalid (%s); a patch is never marked as passed when the base behavior was not reproduced.", model.PhaseAfter, c.countsText())
	default:
		note = fmt.Sprintf("Patch check did not pass: the before runs did not reproduce the vulnerable signal, and the after runs did not establish a clean result (%s); a patch is never marked as passed when the base behavior was not reproduced.", c.countsText())
	}
	reasons = append(reasons, fmt.Sprintf("Patch check did not pass: the vulnerable signal was not reproduced in the before runs, so no after-run outcome can make the patch pass: %s.", c.countsText()))
	return note, reasons
}

// inconclusivePatchAssessment builds the PatchCheck Note and additional Reasons
// for an inconclusive before phase when a patch check was requested. The patch
// is never passed because no clean before result exists to compare against.
func inconclusivePatchAssessment(runs []model.Run, a afterResult) (note string, reasons []string) {
	if r := phaseMismatchReason("after", runs, model.PhaseAfter); r != "" {
		reasons = append(reasons, r)
	}
	c := a.counts
	if len(a.phaseBad) > 0 {
		note = fmt.Sprintf("Patch check did not pass: the before phase was inconclusive, and the after run records are not labelled consistently as the %q phase, so the patch could not be validly compared (%s).", model.PhaseAfter, c.countsText())
	} else {
		note = fmt.Sprintf("Patch check did not pass: the before phase was inconclusive, so no valid patch comparison could be made (%s).", c.countsText())
	}
	reasons = append(reasons, fmt.Sprintf("Patch check did not pass: the before phase was inconclusive, so the after runs cannot establish that a patch fixed the behavior: %s.", c.countsText()))
	return note, reasons
}
