# PG-004 — Evidence-bundle schema review guide (v0.1.0)

**Goal:** review the draft evidence-bundle schema
([`schemas/evidence-bundle.schema.json`](../schemas/evidence-bundle.schema.json))
and a synthetic sealed example
([`examples/evidence-bundle.example.json`](../examples/evidence-bundle.example.json))
with 3 maintainers/platform people. Record what they would trust, what is
missing, and a written decision to revise the schema or explicitly accept it as
v0.1.0.

**Status:** guide only; 0 reviews completed, no acceptance decision yet.

## Before the session

- Send the schema, the example bundle, its Markdown summary
  (`examples/evidence-bundle.example.md`) and the limitations/threat-model
  summary in advance if possible.
- Remind participants the example is synthetic and the repository is an early
  local-first MVP; no hosted service/customer claims.
- Ask permission to record anonymized notes. No customer names/PII in notes.

## 20-minute walkthrough questions

1. **First impression:** Skimming the example bundle, what would you look at
   first to decide whether to trust a `reproduced` verdict?
2. **Subject and environment:** Are `repo`, commits, `base_image_digest`,
   runner/isolation/network mode and limits enough to know what ran? What would
   be missing for your environment?
3. **Recipe and runs:** Does recording the normalized command, runs per phase,
   expected/observed exit codes, durations, log hashes/excerpts and outcomes
   make sense? Is exit-code-as-signal clear, or what extra signal would you
   need before trusting it?
4. **Patch check:** When is `patch_check.passed: true` trustworthy? Are the
   failure notes and mandatory limitations clear enough to prevent
   overclaiming?
5. **Verdicts and language:** Do the four verdicts carry the right semantics?
   Would a skeptic misunderstand `not_reproduced` as “false”? What wording
   would help?
6. **Artifacts and privacy:** Are artifact paths/digests/sizes/redaction
   markers sufficient? What privacy/data-retention concerns would block
   adoption? (Redaction is best effort.)
7. **Signing and trust:** Is optional Ed25519/hybrid signing with a detached
   trust model (public key distributed separately) understandable? What
   rotation, revocation, revocation-list or transparency features would you
   expect before relying on signatures?
8. **Policy/action integration:** Do label/follow-up routing and opt-in
   comments match your intake process? What issue state changes would be safe
   vs forbidden (no auto-close)?
9. **Extensibility/versioning:** Is schema 0.1.0 strict and versioned enough?
   What future fields (e.g. build steps, environment provenance, agent use)
   would you want and how should they be added?
10. **Adoption friction:** What would make you run this in CI or try a pilot?
    What must remain local/offline? Who would need to approve it?

## Feedback capture template (one per reviewer)

```text
Reviewer ID: M-01 / P-01 / AS-01   (no names in repo)
Role/context (anonymized):
Would trust bundle as-is? strongly / with caveats / no — why:
Top 3 missing or confusing fields:
Wording/verdict concerns:
Security/privacy/redaction concerns:
Signing/rotation/revocation expectations:
Versioning/extensibility requests:
Adoption blockers and champions:
Decision input: accept v0.1.0 / revise (list required changes)
Consent for anonymized quote: yes/no
```

## Synthesis and decision rubric

- Collect feedback into a table by reviewer role; separate **required before
  meaningful trust** from **nice-to-have future fields**.
- If all three reviewers accept or only request additive/backward-compatible
  clarification, record explicit acceptance of v0.1.0 and link the notes.
- If a reviewer identifies a correctness/trust blocker (for example missing
  evidence needed to interpret the verdict), revise the schema (version any
  breaking change, update example/docs/tests) and re-review the changed parts.
- Record the final written decision in the roadmap notes/ADR; do not claim
  PG-004 complete from informal conversations without captured feedback.

## Review tracker

| Review ID | Role | Session date | Feedback captured | Decision input | Consent for quote |
|---|---|---|---|---:|---|
| _None yet — add after real sessions_ | | | | | |

Final decision: _pending (schema 0.1.0 is not claimed as reviewed/accepted)_.
