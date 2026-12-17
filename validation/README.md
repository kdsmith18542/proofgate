# Validation preparation (Phase 0)

This directory contains **preparation artifacts only** for Phase 0. The owner
override in [ADR 0001](../docs/decisions/0001-owner-override-phase-0.md) allowed
engineering to start; it did **not** complete validation.

Nothing here claims that interviews, labelled reports, pilot commitments,
feedback or paid-buyer signals exist. Do not mark PG-001–PG-005 complete until
the acceptance criteria in [ROADMAP.md](../ROADMAP.md#phase-0--validation-weeks-02)
are met with real, consenting participants.

| Artifact | Roadmap ticket | Preparation status | Still requires humans |
|---|---|---|---|
| [`interview-guide.md`](interview-guide.md) | PG-001 | Draft script, role-specific probes, note-taking template and signal definitions are ready. | 15+ completed interviews (10 maintainers, 3 VDP/bug-bounty, 2 AppSec); consent; synthesized top-three pain points. |
| [`report-labelling-guide.md`](report-labelling-guide.md) + [`report-labelling-template.csv`](report-labelling-template.csv) | PG-002 | Labelling schema, anonymization checklist, adjudication process and CSV template are ready. | Collecting 20 real reports with ground truth, consent, ≥10 usable reproducers, and safe storage outside the repo. |
| [`landing-page-copy.md`](landing-page-copy.md) | PG-003 | Draft page/problem copy and waitlist form fields are ready. | Publishing the page/form and collecting ≥25 qualified sign-ups or referrals. |
| [`schema-review-guide.md`](schema-review-guide.md) | PG-004 | Review script, walkthrough questions and feedback rubric are ready. | Review with 3 maintainers/platform people and a written revise-or-accept decision for v0.1.0. |
| Go/no-go review | PG-005 | Depends on PG-001–PG-004 evidence. | Written decision by the owner after the validation gate is assessed. |

## Privacy and consent rules

- Obtain explicit consent before recording or retaining interview notes or
  report content. Explain how quotes/results may be used.
- Do not commit real vulnerability reports, reporter names, emails, handles,
  private repository URLs, customer names, credentials or personal data to this
  repository or fixtures. Keep raw material in an access-controlled location
  outside git; keep only anonymized IDs/quotes here if consented.
- Treat reports as untrusted data: never execute reproducers on the host; use
  the ProofGate sandbox or an isolated disposable VM and inspect inputs first.
- Redaction in ProofGate is best effort, not a guarantee; do not feed live
  secrets to untrusted reproducers.

## Tracking the gate

Use the tables in each guide to count completed sessions/reports. When asking
for the go/no-go review, attach anonymized notes, the labelled-report index,
pilot commitments and paid-buyer signals; otherwise the original gate remains
open and public launch/hosted services/pricing/licensing remain deferred.
