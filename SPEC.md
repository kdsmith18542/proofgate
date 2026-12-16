# ProofGate — Product Specification

| Field | Value |
|---|---|
| Working name | ProofGate (placeholder; trademark/domain check pending) |
| Version | 0.1.0 |
| Date | 2026-12-15 |
| Stage | Problem/solution definition; pre-validation |
| Working implementation language | Go (per original brief; a starting assumption, not the reason for the idea) |
| Primary buyer | Bug-bounty/VDP platforms, program owners, AppSec teams and open-source foundations |
| Primary user | Maintainers and security responders handling incoming AI-generated vulnerability reports |
| MVP target | Narrow CLI + sandbox runner + evidence bundle + GitHub Action, 6–8 weeks after validation |
| Validation gate | 15+ interviews, 3 maintainer pilot commitments, 2 paid-buyer signals |
| Related docs | [README](README.md) · [ROADMAP](ROADMAP.md) · [RESEARCH](RESEARCH.md) · [schema](schemas/evidence-bundle.schema.json) |

## 0. Summary

ProofGate decides whether an incoming vulnerability report has reproducible evidence before a human spends time triaging it. It ingests a report and a target repository, runs the supplied reproducer in an isolated environment, compares the vulnerable and patched revisions where available, and emits a signed evidence bundle plus a plain-language verdict: reproduced, not reproduced under these conditions, needs information, or inconclusive.

The product is **not** a vulnerability scanner and does **not** generate exploits against live systems. Its differentiator is independent, deterministic, cross-vendor verification. The first market is open-source maintainers and vulnerability disclosure programs that are being buried by plausible-but-unverified AI reports.

## 1. Problem and evidence

- **Discovery is scaling; validation is not.** OpenAI's Dynamic Weird Machine Programming article says finding bugs was often much easier than validating them; impact requires knowing whether a finding is real, what an attacker can do with it, and how urgently to act. See [RESEARCH.md](RESEARCH.md#evidence).
- **The receiving side is breaking.** cURL's confirmed-report rate fell from above 15% to below 5% starting in 2025, and it ended its bug bounty on 31 January 2026. Google reportedly paused product-vulnerability submissions to its open-source VRP into 2027 after a rise in invalid AI submissions.
- **Verification makes AI discovery usable.** Mozilla used GPT‑6 Cyber to find 146 Firefox bugs in about three weeks, including 17 high-severity bugs. Its workflow only works because of a deterministic gate (for example, a crash reproducer) and a second agent that checks the finding and whether the first agent altered code. It reports finding and fixing roughly eight times as many bugs as in 2025.
- **Existing help is thin or high-touch.** OpenAI's Patch the Planet with Trail of Bits assigns human security engineers to 19 projects; it is not available to the long tail of projects and ordinary VDPs. Bug-bounty platforms and code-scanning vendors are adding AI triage/fix features, but they are generally tied to their own discovery engines or platforms.
- **The cost of a false positive is human attention.** Maintainers already describe losing time and morale to AI-slop reports. A verification result must therefore be evidence-backed and honest about its limits, not another opaque AI opinion.

## 2. Users, buyers and design partners

### Primary user

An open-source maintainer or security responder for a project with roughly 1,000–50,000 GitHub stars, a vulnerability disclosure process, and no dedicated security team. They receive private vulnerability reports, security-issue labels, or bug-bounty submissions and need to decide quickly whether a report deserves engineering time.

### Economic buyer

- **Bug-bounty and hosted-VDP platforms** that pay for triage efficiency, reporter quality and program satisfaction.
- **Vulnerability disclosure program owners / AppSec leaders** at software companies that already receive AI-generated reports and scanner findings.
- **Open-source foundations and sponsors** that want to fund verification capacity for critical projects.
- Later: cyber insurers and diligence teams that value an auditable verification and patch record.

Maintainers are users and the distribution engine, not the primary payer.

### First design partners

3–5 maintainers of Go or containerized projects with active advisories, plus 1 bug-bounty platform or VDP owner willing to look at a verification gate. Do not depend on a single platform for access.

## 3. Jobs to be done

When an AI-generated vulnerability report arrives, I want to know whether the claimed behavior can be reproduced under controlled conditions, so I can decide whether to investigate it now, ask the reporter for evidence, or close it without spending hours.

When I have a candidate fix, I want to know whether it actually removes the demonstrated behavior, so I can ship a security release with confidence.

When I run a disclosure or bounty program, I want a lightweight evidence standard so reporters self-check before submitting and valid findings reach the right people faster.

## 4. Product principles and non-goals

### Principles

1. **Evidence before opinion.** The core verdict rests on command execution results and reproducible environment metadata, not a language-model judgment.
2. **Explicit uncertainty.** “Not reproduced under these conditions” is not “false.” Every verdict states its scope and limitations.
3. **Vendor-neutral and model-agnostic.** The same gate works for reports from any AI tool or human reporter. Frontier-model access is optional, never required.
4. **Local-first by default.** The first releases run on the user's machine or CI runner. No source code, report, or evidence leaves the user's trust boundary unless they choose a hosted service later.
5. **Consent and safety.** Untrusted reproducers run only in an isolated sandbox, with no network or secrets by default. ProofGate never tests live third-party targets.
6. **Never auto-accuse.** The tool does not publicly label a reporter as fraudulent. It records what happened and helps the maintainer request better evidence.

### Non-goals (MVP)

- Finding new vulnerabilities or generating proof-of-concept exploits.
- Exploiting remote or live systems.
- Replacing bug-bounty platforms, SAST, DAST, SCA, or code review.
- Automatically closing reports or shaming reporters.
- Hosting multi-tenant execution of hostile code on day one.
- Supporting every language and build system at launch.

## 5. End-to-end workflow

```text
report + target repo / commit
            │
            ▼
 1. Ingest and record the claim (no LLM needed)
            │
            ▼
 2. Build an ephemeral sandbox from the repo/image
            │
            ▼
 3. Run the reproducer N times against the base revision
            │
            ▼
 4. If a candidate patch/ref exists, run the same recipe against it
            │
            ▼
 5. Verdict engine → reproduced / not reproduced / needs information / inconclusive
            │
            ▼
 6. Sign and publish the evidence bundle (Markdown + JSON)
            │
            ▼
 7. Policy gate routes only accepted verdicts to human triage
```

## 6. Functional requirements

| ID | Priority | Requirement | Acceptance criteria |
|---|---|---|---|
| FR-01 | P0 | Ingest a report from a Markdown file, a GitHub private vulnerability advisory/issue, or a JSON payload. Extract or store: repository, base commit, patch/ref if any, claim summary, reproducer command/test, report source and URL/hash. | A sample report in each supported format produces a normalized `claim` record. No LLM is required. |
| FR-02 | P0 | Build a sandbox environment from a user-supplied Dockerfile/devcontainer, Compose file, or prebuilt image digest. | Image digest is recorded; network is disabled by default; no host secrets are mounted; build failures produce a clear `needs_information`/`error` result. |
| FR-03 | P0 | Execute a reproduction recipe: shell command, Go test, or arbitrary test command. Run `runs_per_phase` times (default 3, max 50) with a configurable timeout and resource limits. | Every run records exit code, duration, outcome and a hashed/redacted log excerpt. Timeout and crash are distinguished. |
| FR-04 | P0 | Produce a verdict using explicit rules. If a patch is available, compare before/after runs. | Unit tests cover all transitions: reproduced, not_reproduced, needs_information, inconclusive. Command execution is never skipped silently. |
| FR-05 | P0 | Emit a signed (or signable) evidence bundle conforming to `schemas/evidence-bundle.schema.json`. | JSON validates against the schema; a Markdown summary renders the same verdict and limitations; tampering with the JSON is detectable after signing. |
| FR-06 | P0 | Provide a GitHub Action that runs on a chosen label or manual dispatch, uploads the evidence artifact, and posts a comment only when explicitly enabled. | A test repository can run the action, upload a bundle, and produce a readable comment. No comment is posted by default. |
| FR-07 | P1 | Policy gate: configure which verdicts permit triage; label or move issues; generate a reporter follow-up message for missing evidence. | Policy is declarative and tested. Unknown verdict values fail closed. |
| FR-08 | P1 | Redact secrets and cap stored artifacts/logs by size; support a configurable retention period. | Canary secrets placed in the environment never appear in the bundle; oversize artifacts are rejected or truncated with a marker. |
| FR-09 | P2 | Optional agent-assisted completion: the customer supplies their own model/agent keys to attempt to finish an incomplete reproducer inside the sandbox. | Disabled by default; requires explicit flag and policy allowlist; all agent actions are logged; the agent cannot access the network unless separately allowed. |
| FR-10 | P1 | Local history in SQLite so a maintainer can find prior verifications and detect reopened/repeated reports. | Query by repository, report fingerprint, verdict, and date. |
| FR-11 | P2 | Platform API for bug-bounty/VDP integrations. | Authenticated API can submit a report reference and receive a signed verdict; no source code is exposed to other tenants. |

## 7. Evidence bundle

The contract is [schemas/evidence-bundle.schema.json](schemas/evidence-bundle.schema.json). See also [examples/evidence-bundle.example.json](examples/evidence-bundle.example.json).

Top-level fields:

- `schema_version`, `bundle_id`, `created_at`, `generator`.
- `subject`: repository, base commit, optional patched commit, optional image digest.
- `claim`: normalized claim summary, source channel, URLs and report hash.
- `verdict`: one of `reproduced`, `not_reproduced`, `needs_information`, `inconclusive`.
- `environment`: runner, isolation type, network mode, OS/arch and limits.
- `recipe`: type, command, runs per phase and expected exit codes.
- `runs`: per-run phase, index, exit code, duration, outcome and optional signal/log excerpt/hash.
- `patch_check`: whether the patch was evaluated and whether it passed.
- `artifacts`: paths, digests, media types, sizes, redaction markers.
- `limitations`: mandatory, human-readable statements of what this bundle does and does not prove.
- `signature`: optional signature block (scheme `ed25519` or hybrid `ed25519+ml-dsa-65` implemented; `cosign`/`sigstore-bundle` reserved and not implemented).

**Verdict rules (v0):**

- `reproduced`: at least one complete run in the vulnerable phase shows the claimed vulnerable signal under the recipe; if a patch is present and the recipe is a “fails-before/passes-after” test, the patched phase must pass.
- `not_reproduced`: all runs completed but none produced the claimed signal under the documented conditions.
- `needs_information`: the report/recipe/environment is incomplete or cannot be built from the provided inputs.
- `inconclusive`: the tool could not complete a valid comparison (for example runner error, flaky environment, or conflicting runs).

## 8. Architecture (working design)

```text
cmd/proofgate                CLI entry point
internal/ingest              report adapters (Markdown, GitHub, JSON)
internal/recipe              recipe parsing and normalization
internal/sandbox             Docker runner, limits, cleanup, image digests
internal/verifier            run orchestration, repeatability, verdict rules
internal/evidence            bundle builder, hashing, signing, Markdown render
internal/policy              gates and labeling rules
internal/store               SQLite history
internal/githubapp           Action/App glue
schemas/                     versioned JSON Schema contracts
examples/                    sample bundles and fixtures
```

- **Language:** Go. Start with the standard library, `cobra`, the Docker Engine Go SDK (or containerd where appropriate), `go-git`, and `sigstore-go`/cosign for optional signing. Prefer a pure-Go SQLite driver to avoid cgo unless the team decides otherwise.
- **Sandbox:** Linux containers are the first target; Docker Desktop/WSL2 is acceptable for local Windows development. Default network disabled; non-root user; read-only base filesystem; ephemeral workspace; CPU, memory and wall-clock limits; no Docker socket inside the container; no host secrets. gVisor/Firecracker are later hardening, not MVP dependencies.
- **Portability:** CLI should work on Linux, macOS and Windows with a Docker-compatible runtime. CI examples target Linux.
- **Determinism:** record runner version, environment digest, command arguments and run counts. Do not silently retry a failed phase; retries are explicit and recorded.
- **Extensibility:** language-specific recipes are plugins/adapters, not hard-coded branches in the verdict engine. Start with Go test and shell recipes.

## 9. Security, privacy and safety

- Treat reports and reproducers as hostile input. Never execute them on the host. Never pass report text to an agent as instructions unless the user explicitly opts into agent-assisted mode and the agent is sandboxed.
- Default to no network. If dependencies must be fetched, use an explicit, logged build phase and then disable network for the vulnerability run.
- Never mount host environment variables, SSH agents, cloud credentials or Docker sockets into the verification container.
- Redact likely secrets in logs and mark artifacts as redacted. Cap log/artifact sizes.
- Signing proves integrity and origin of the bundle; it does not by itself prove the claim. State this in the README.
- The tool must work offline for the core verification path; no telemetry by default. Any hosted feature needs explicit customer opt-in and a data-flow review.
- Provide a clear authorization notice: use only on repositories and reports you are allowed to test.

## 10. MVP scope

**In scope (6–8 weeks after validation):**

- CLI `proofgate verify` and `proofgate patch-check`.
- Markdown and JSON report ingestion; GitHub Action wrapper.
- Docker sandbox with network disabled by default.
- Shell recipe + Go test recipe; configurable runs, timeouts and limits.
- Verdict engine with the four verdicts and explicit limitations.
- Evidence bundle v0.1.0, optional Ed25519 or hybrid Ed25519 + ML-DSA-65 signing, Markdown summary.
- Test fixtures and a deliberately vulnerable demo project.
- Basic docs and a local SQLite history.

**Out of scope for MVP:**

- Automatic exploit generation, remote exploitation, C/C++/kernel special handling.
- Hosted multi-tenant sandbox service.
- GitHub App installation flow beyond a repository Action.
- Reporter reputation or public scoring.
- Full policy configuration UI; SSO; billing integration.
- LLM-assisted reproduction by default.

## 11. Metrics and validation gate

### Before writing production code (validation gate)

- 15+ customer interviews: 10 maintainers, 3 bug-bounty/VDP leads, 2 AppSec leads.
- 20 real AI-generated reports collected and labelled for ground truth (confirmed bug vs. not confirmed / incomplete).
- At least 3 maintainers commit to a pilot.
- At least 2 platform/AppSec/buyer interviewees indicate a real budget or paid-pilot path.
- At least one platform or foundation accepts a follow-up conversation.

### After MVP / beta

- 5 active design partners.
- At least 100 reports processed with evidence bundles.
- False-verification rate below 5% on a labelled ground-truth sample.
- Median time to first verdict under 20 minutes for small/medium repositories.
- At least 3 maintainers report 30%+ reduction in time spent on unverified reports.
- At least 2 paid pilots or 1 signed platform/foundation pilot.

## 12. Pricing and packaging (hypotheses)

| Tier | Price (hypothesis) | Contents |
|---|---|---|
| Community | Free for public repositories | CLI, GitHub Action, local runner, evidence bundle |
| Team | ~$199/month per team | Private repositories, verification history, policy templates, 100 verifications/month, hosted dashboard optional |
| Enterprise / platform | ~$15k–$50k/year | Self-hosted runner, SSO, audit logs, custom recipes, unlimited verifications, support, API |
| Foundation / sponsor seats | Negotiated | Free or subsidized seats for critical open-source projects |

Do not charge for the open standard. Charge for workflow, history, policy, support and platform integration.

## 13. Go-to-market and distribution

- Open-source the CLI and Action; publish the evidence-bundle format and invite other tools to emit or verify it.
- First users: maintainers who have recently complained publicly about AI-generated reports; Go/containerized open-source projects; VDP owners; foundations funding maintainer security.
- Launch asset: a careful, anonymized report such as “What 20 AI-generated vulnerability reports looked like when we tried to reproduce them.”
- Channel: GitHub Marketplace/Actions, Homebrew/Scoop, security and open-source communities, foundation working groups, two or three design-partner case studies.
- Do not rely on maintainers paying. Close platform, foundation, and AppSec-team pilots.

## 14. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Frontier labs or platforms bundle free verification | Compete on independence, cross-vendor support, open evidence format, and the long-tail workflow; integrate other models/tools rather than fight them. |
| Running untrusted reproducers is dangerous | Self-hosted/customer-side runner, no network by default, strict sandbox limits, explicit authorization, no secrets; do not host hostile code early. |
| Maintainers do not pay | Treat maintainers as users; sell to platforms, foundations and AppSec teams. Test paid signals before building billing. |
| “Not reproduced” is mistaken for “false” | Use exact verdict language and mandatory limitations; provide a reporter follow-up path; never auto-close or publicly shame. |
| Verification can be gamed | Compare base vs. patch, check environmental tampering, record commands/artifacts; avoid relying solely on pass/fail assertions supplied by the reporter. |
| A single platform dependency | Support multiple ingestion paths (Markdown, GitHub, API) from day one; do not require app installation for the CLI. |
| Scope creep into scanning | Enforce the non-goals in the spec; ProofGate verifies claims, it does not discover them. |

## 15. Open questions

1. What is the smallest useful reproducer contract? Is a shell script plus expected exit codes enough for the majority of real reports?
2. Which source channels matter most to maintainers: GitHub private advisories, email, bug-bounty forms, or platform APIs?
3. Will platforms pay for verified reports, or will they build verification in-house and only consume an open schema?
4. What is the minimum evidence that makes a “reproduced” verdict trustworthy to a skeptical maintainer? 
5. How do we handle builds that require network access or proprietary dependencies without weakening isolation?
6. Is a maintainer-facing dashboard needed at all, or can the CLI + Action + Markdown comment be the product?

## 16. References

See [RESEARCH.md](RESEARCH.md) for the evidence summary and direct links. The broader market context is in [the research brief](../../ai-cyber-go-opportunity-brief.md), Sections 1–4 and 9.

