# PG-003 — Landing page copy draft

**Status:** draft copy and waitlist fields only. No page is deployed, no
analytics/payment/hosted service is connected, and no sign-ups exist. Publishing
the page and collecting 25 qualified sign-ups/referrals remain outstanding.

## Hero

**No reproducible proof, no triage.**

ProofGate verifies incoming AI-generated vulnerability reports before a human
spends time triaging them. It runs the claimed reproducer in an isolated,
network-disabled container against the vulnerable and patched revisions and
emits a signed evidence bundle with an explicit verdict.

Primary CTA: **Join the early-access waitlist** (or “Talk to us about a
verification pilot”).

Secondary link: **See a synthetic evidence bundle** →
[`examples/evidence-bundle.example.json`](../examples/evidence-bundle.example.json)
(local viewer link once the page is hosted; the shipped example is synthetic).

## Problem

AI has made vulnerability discovery cheap. Validation is still human work.
Maintainers and VDP teams are receiving more plausible-but-unverified reports
and losing hours to reports that cannot be reproduced. Existing triage tools
often add another opaque AI opinion instead of evidence.

**The cost of a false positive is human attention.**

## What ProofGate does

1. **Ingest** a report and record the claim, repository, commits, runtime image
   and reproducer command — no LLM required.
2. **Isolate** execution in a hardened Docker sandbox: no network by default,
   read-only root filesystem, non-root user, dropped capabilities, resource
   limits, fixed environment, no host secrets or Docker socket.
3. **Run** the recipe multiple times before the patch and, when present, after
   the patch; every run records exit code, duration, bounded redacted logs and
   outcome.
4. **Decide** with deterministic rules: `reproduced`, `not_reproduced`,
   `needs_information` or `inconclusive`, with mandatory scope limitations.
5. **Publish** a sealed evidence bundle (JSON + Markdown + log artifacts) with
   optional Ed25519 or hybrid Ed25519 + ML-DSA-65 signing, plus an optional
   declarative policy for labels and non-accusatory reporter follow-up.

## Honest by design

- **`not_reproduced` is not “false.”** It means the claimed signal was not
  observed under the recorded conditions.
- **We never auto-close reports or shame reporters.** The policy gate can label
  and request better evidence; a human decides.
- **Local-first and vendor-neutral.** The core path runs offline on your machine
  or CI runner, uses an open schema, and never calls a model by default.
- **Evidence, not opinion.** The verdict comes from recorded commands and
  outcomes, not a language-model judgment.

## How it fits your workflow

- **CLI:** run `proofgate verify --report FILE --repo . --image <digest-pinned
  ref>` (or build from your Dockerfile/Compose/devcontainer).
- **GitHub Action:** trigger on a label or manual dispatch, upload the evidence
  artifact, and opt in to comments/policy routing only when you choose.
- **Integrations (planned / pilot conversations):** bug-bounty/VDP platforms
  and AppSec teams can standardize on the signed bundle format; no hosted
  multi-tenant service is offered today.

## Who it's for

Maintainers of Go/containerized open-source projects drowning in unverified
reports; vulnerability disclosure programs and bug-bounty platforms; AppSec
teams with internal report intake; foundations funding maintainer security.

## Waitlist / pilot form fields

Collect only what is needed; do not connect third-party analytics by default.

- Email address (waitlist contact)
- Role: maintainer / VDP or bug-bounty lead / AppSec / platform / other
- Project or organization type (optional; open-source project, software company,
  platform, foundation, other)
- Approximate repository size or reports per month (optional ranges)
- “How many AI-generated or unverified security reports did you receive in the
  last month?” (optional; helps qualify interest)
- “Would you be open to a 20-minute workflow interview or a local CLI pilot?”
  (yes/no; do not embed interview scheduling secrets)
- Consent checkbox: “You may contact me about ProofGate early access and
  research. I can unsubscribe at any time.”

Submission/acceptance criteria for PG-003: page live and at least 25 qualified
sign-ups or interview referrals by end of week 2. Until then, the waitlist/page
status is **not live / 0 qualified sign-ups**.

## Short problem write-up outline (for a linked post)

1. Discovery is scaling; validation is still human attention.
2. Evidence: recent AI-generated report volume, maintainer time, signal-to-noise
   complaints, existing high-touch programs.
3. The missing primitive: a deterministic reproducer gate + explicit
   uncertainty + signed evidence bundle.
4. What ProofGate is / is not: verifies claims, does not scan, exploit live
   targets, auto-close or replace human triage.
5. Status honestly: early local-first MVP under development; validation
   interviews and design-partner pilots still open. Ask for interviews/pilot
   interest.
