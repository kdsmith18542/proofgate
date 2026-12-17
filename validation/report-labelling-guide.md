# PG-002 — Report labelling guide

**Goal:** collect 20 real, consenting/anonymized AI-generated vulnerability
reports with ground-truth labels (at least 10 with usable reproducers) to test
ProofGate's verdicts and false-verdict rate. No real report content or reporter
PII belongs in this repository.

## Required columns

Use [`report-labelling-template.csv`](report-labelling-template.csv). Keep the
filled file outside git or in an access-controlled workspace; only aggregate,
anonymized counts belong in the repo unless consent explicitly allows more.

| Column | Meaning / allowed values |
|---|---|
| `report_id` | Anonymous sequential ID (`R-001`, …). No reporter/repo names. |
| `source_channel` | `github_advisory`, `issue`, `bug_bounty`, `scanner`, `api`, `manual` (matches report schema). |
| `received_month` | Coarse `YYYY-MM` only. No exact timestamp. |
| `repo_identifier` | Fictional/anonymized identifier or syntax-only placeholder, e.g. `project-a` or `github.com/anon/project-a`; never a private URL. |
| `report_format` | `json`, `markdown`, `github_issue`, `github_advisory`, or `free_text` if not directly ingestible. |
| `has_reproducer` | `yes`, `no`, or `partial` (a command/steps exist but are incomplete/unrunnable). |
| `usable_reproducer` | `yes` only when a reviewer can turn the supplied steps into a deterministic command with an observable vulnerable signal; otherwise `no`. |
| `recipe_type` | `shell`, `go_test`, `command`, or `n/a` if no recipe. |
| `expected_verdict` | Proposed ground truth: `reproduced`, `not_reproduced`, `needs_information`, or `inconclusive` (see definitions). |
| `ground_truth_status` | `confirmed_bug`, `not_confirmed_or_incomplete`, or `unknown`; maps to whether maintainers confirmed a real issue and whether the reproducer proves the claim. |
| `basis` | Short reason for the label: observed outcome, maintainer confirmation, missing reproducer/steps, environment/flakiness, etc. |
| `consent_status` | `explicit_consent`, `anonymized_internal_use_only`, or `synthetic` (synthetic fixtures are not counted toward the 20 real reports). |
| `notes` | Short anonymized notes only; no secrets, PII, raw logs, private URLs or exploit payloads against live systems. |

## Verdict definitions for labelling

- **`reproduced`** — The supplied reproducer can be run under controlled
  conditions and demonstrates the claimed behavior on the named vulnerable
  revision. If a candidate patch is part of the claim, the same recipe is clean
  after the patch.
- **`not_reproduced`** — A runnable reproducer completed under the documented
  conditions but did not show the claimed vulnerable signal. This is **not** a
  label meaning “the report is false”; record that nuance in `basis`.
- **`needs_information`** — Required inputs are missing or unusable: no
  command/steps, missing commits/patched ref, no usable runtime image/build,
  unactionable environment, or the reproducer relies on private/live targets.
- **`inconclusive`** — A runnable comparison could not be completed validly:
  flaky/conflicting runs, timeout/error, or environment problems after inputs
  were present.

When ground truth is disputed, record `ground_truth_status=unknown` and have a
second reviewer adjudicate; do not force a verdict.

## Collection and consent checklist

1. Prefer reports and repositories you are authorized to inspect. Ask for
   explicit consent to anonymize and use report structure/outcomes for
   validation; never assume access to private repositories.
2. Do not test live third-party systems. Replace live endpoints with local
   synthetic targets; if the report only makes sense against a live target,
   label it `needs_information`/out of scope rather than testing it.
3. Anonymize before storing/processing outside the reporter's system: remove
   names, emails, handles, organization/customer names, private URLs, tokens,
   internal hostnames, absolute paths, and commit metadata that identifies a
   private repo. Keep a mapping only if needed and secured outside the repo.
4. Treat reports and reproducers as hostile input. Never run untrusted commands
   on the host; use ProofGate's sandbox or a disposable isolated VM, and review
   the recipe first.
5. Do not commit raw reports, logs, secrets or PII. Store raw consented material
   in an access-controlled location with retention/deletion dates; commit only
   aggregate counts and, if consented, synthetic/fully anonymized excerpts.
6. For synthetic fixtures derived from real reports, document that they are
   synthetic and keep them labeled `synthetic` so they are not counted toward
   the 20 real reports.

## Labelling workflow

1. **Intake:** assign `report_id`, record channel/month, store raw material
   outside git, hash it locally if tracking duplicates.
2. **Extract claim:** summarize the claimed bug without copying PII; note the
   target revision and whether a patch exists.
3. **Assess reproducer:** extract command/steps; note missing runtime/image/
   target details. Mark `has_reproducer` and `usable_reproducer` independently.
4. **First label:** assign `expected_verdict` and `ground_truth_status` using the
   definitions above, with a concrete `basis`.
5. **Verification/adjudication:** if runnable, execute via ProofGate in an
   isolated environment and compare the recorded verdict with the label; if
   labels disagree, a second reviewer adjudicates and notes why.
6. **Privacy review:** check CSV and any excerpts for PII/secrets/private URLs
   before sharing. Delete/retain raw material per consent.
7. **Summary:** report counts by channel, usable-reproducer rate, expected
   verdict distribution, observed-vs-expected mismatches, and false-verdict
   candidates for PG-005/PG-204.

## Current collection status

No real reports have been collected or labelled yet. Synthetic fixtures under
[`examples/reports/`](../examples/reports/README.md) demonstrate the format
only and do not count toward PG-002.

| Metric | Target | Actual |
|---|---:|---:|
| Real labelled reports | 20 | 0 |
| Reports with usable reproducers | ≥10 | 0 |
| Explicit consent/anonymization recorded | 20 | 0 |
| Second-reviewer adjudications | as needed | 0 |
