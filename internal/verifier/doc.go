// Package verifier implements ProofGate's deterministic verdict engine (PG-105).
//
// Evaluate is a pure function of its Input: it never reads the clock, the
// filesystem, the network, or the environment. Reasons, PatchCheck.Note and
// Limitations are stable for the same observations, which keeps evidence
// bundle identities reproducible.
//
// # Run classification
//
// ClassifyRun maps a recorded phase, exit code and timeout flag to one of the
// per-run outcomes in package model:
//
//   - timedOut is true => timeout, whatever the phase or exit code (the exit
//     code may be -1).
//   - phase "before": exit code == ExpectedBeforeExitCode => vulnerable_signal;
//     exit code == ExpectedAfterExitCode => no_vulnerable_signal; anything
//     else => error.
//   - phase "after": exit code == ExpectedAfterExitCode => no_vulnerable_signal;
//     exit code == ExpectedBeforeExitCode => vulnerable_signal; anything else
//     => error.
//   - any other phase => error.
//
// Expected exit codes are compared in the order shown, so a recipe whose two
// expected codes are equal is ambiguous; such recipes are rejected by recipe
// validation before they reach this package. An infrastructure failure that
// prevents a run from starting is recorded by the caller as the "error"
// outcome directly.
//
// # Verdicts
//
// Evaluate works from the Outcome fields already recorded on the model.Run
// values; it does not re-derive them from exit codes. An Outcome value that is
// not one of the four known outcomes (including the empty string) counts as
// "unknown". Every run whose Phase does not match the slice it appears in
// ("before" for Before, "after" for After) makes that phase inconsistent; an
// inconsistent before phase is inconclusive and an inconsistent after phase
// fails the patch check. The After slice is only consulted when
// PatchRequested is true; it is ignored otherwise and PatchCheck is nil.
//
// Let N = Recipe.RunsPerPhase. Evaluate applies these rules in order:
//
//  1. needs_information: N <= 0; len(Before) == 0; len(Before) != N; or
//     PatchRequested and (len(After) == 0 or len(After) != N). Missing,
//     extra, or unconfigured executions are never skipped, inferred, or
//     truncated. No PatchCheck is returned because nothing was validly
//     evaluated.
//
//  2. inconclusive: the before phase is inconsistent, any before run is
//     timeout/error/unknown, or before runs disagree (at least one
//     vulnerable_signal and at least one no_vulnerable_signal). Reasons state
//     the counts. If a patch was requested and the after run count is
//     complete, a PatchCheck{Evaluated: true, Passed: false} with an
//     explanatory Note is returned so the bundle explicitly records that the
//     patch was not shown to pass.
//
//  3. reproduced: every before run is vulnerable_signal. Without a patch
//     request PatchCheck is nil. With a patch request PatchCheck is
//     {Evaluated: true, Passed: ...}; Passed is true only when the after
//     phase is consistent and every after run is no_vulnerable_signal. All
//     other after outcomes (still vulnerable, timeout, error, unknown,
//     conflicting, or mislabelled) leave Passed false with a deterministic
//     Note. The verdict stays reproduced even when the patch does not pass.
//
//  4. not_reproduced: every before run is no_vulnerable_signal. Without a
//     patch request PatchCheck is nil. With a patch request PatchCheck is
//     {Evaluated: true, Passed: false} with a Note; a patch is never marked
//     passed when the base behavior was not reproduced, whatever the after
//     runs show. not_reproduced means the signal was not observed under the
//     recorded conditions; it does not mean the report is false.
//
// PatchCheck.BaseCommit and PatchCheck.HeadCommit are always left empty for
// the caller to fill from the evaluated subject. When Evaluate returns a
// non-nil PatchCheck, Evaluated is true. Note and Reasons never include
// wall-clock values, durations, or data beyond the recorded phases, counts,
// outcome names, and phase labels.
//
// # Limitations
//
// Limitations returns mandatory, plain-language scope statements for a
// verdict. It always includes the general limits (only recorded conditions
// are covered, reproduction does not establish exploitability in every
// deployment, and the verdict is not a guarantee that no other vulnerability
// exists), adds verdict-specific statements for reproduced, not_reproduced,
// needs_information and inconclusive, and adds a note about the patch check
// whenever PatchCheck is non-nil. Statements are deterministic, contain no
// wall-clock values, and never accuse a reporter.
package verifier
