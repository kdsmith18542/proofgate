# ProofGate — Roadmap and Validation Plan

**Stage:** early development started · **Validation gate:** still open (not passed).

> **Gate override (2026-12-15):** The owner explicitly directed development to start. This is recorded in [ADR 0001](docs/decisions/0001-owner-override-phase-0.md). The Phase 0 items below remain outstanding and are not claimed as complete; the original validation rule remains the default for any work not covered by that instruction. Development status is tracked in [README.md](README.md#current-state).

## Milestone overview

| Milestone | Timing | Goal | Exit gate |
|---|---|---|---|
| Phase 0 — Validation | Weeks 0–2 | Prove the pain and find design partners | 15+ interviews, 20 labelled reports, 3 maintainer pilots, 2 paid-buyer signals |
| Phase 1 — MVP | Weeks 3–6 (6–8 if part-time) | Build the narrow verifier | Working CLI + Action + evidence bundle on 3 real projects |
| Phase 2 — Private beta | Weeks 7–8 | Test with real maintainers | 5 active partners; time-saved and false-verdict data collected |
| Phase 3 — Launch and paid pilots | Weeks 9–12 | Open-source launch and first revenue | 30 repos enabled, 250 reports processed, 2 paid pilots or 1 platform pilot |

## Implementation status

_As of 2026-12-16. This tracks early development under the owner override in [ADR 0001](docs/decisions/0001-owner-override-phase-0.md); it does not mark Phase 0 complete._

| Ticket | Status | Evidence / remaining work |
|---|---|---|
| PG-101 — CLI skeleton and config | **Done** | `proofgate verify`, `patch-check`, `bundle verify`, `policy validate/evaluate`, `history list/show/prune`, `keygen`, `version`; strict YAML config; documented exit codes; no telemetry. `verify --help` documents inputs. Build, vet, `gofmt` and `go test -race ./...` are clean locally. |
| PG-102 — Report ingestion | **Done** | Normalized JSON, Markdown, exported GitHub issue payload and exported GitHub advisory payload adapters with strict validation and raw-byte hashing. Four synthetic fixtures normalize to the same claim/subject/recipe; malformed input fails with actionable `needs_information` errors. No network fetch. |
| PG-103 — Docker sandbox runner | **Done — live-validated in CI** | Docker CLI runner with digest-pinned image, no network, read-only rootfs, non-root UID, dropped caps, no-new-privileges, CPU/memory/PID/tmpfs limits, fixed env, bounded logs and timeout cleanup. Unit tests use an injected fake Docker CLI; the GitHub Actions **Docker live checks** job additionally ran on Docker 29.4.2 with digest-pinned `alpine@sha256:d9e853e8…` and proved exit/log capture, UID 65534, read-only root and `/workspace` (against a deliberately writable snapshot directory), writable `/tmp`, DNS/HTTP blocked, host canary absent from container env, timeout recording, non-zero exit cleanup and timeout cleanup. Sandbox image builds and explicit pull were added later by PG-110. |
| PG-104 — Recipe execution and runs | **Done — live-validated in CI** | Shell/command argv recipes and `go_test` default command; runs 1–50 per phase; timeouts, captured exit codes, durations and bounded redacted logs; runner errors recorded as `error` runs. The live CLI test ran the real Docker runner on a local two-commit repo: before-fail/after-pass produced a signed `reproduced` bundle with `patch_check.passed=true`; a passing base produced `not_reproduced` (exit 2); `sleep 30` with a 1 s limit produced `inconclusive` (exit 4) with a recorded `timeout`. |
| PG-105 — Verdict engine | **Done** | Pure, deterministic classification and evaluation; table-driven tests for all verdicts, patch pass/fail, conflicts, timeouts, errors, missing/extra runs and run-count mismatches. A patch is never passed when the before phase was not reproduced or the outcome did not change. Mandatory limitations tested. |
| PG-106 — Evidence bundle and signing | **Done** | Schema 0.1.0 validation against embedded schema; deterministic `bundle_id` (stable across timing, sensitive to recorded observations); Ed25519 sign/verify with tamper tests; redacted bounded logs; Markdown summary; safe writes. Example bundle and Markdown are generated and verified by tests. Cosign/Sigstore is not implemented; Ed25519 only until PG-109 added the hybrid scheme. |
| PG-107 — GitHub Action | **Done — live-validated** | Root [`action.yml`](action.yml) builds ProofGate from the action path, verifies a report path or a fetched issue/PR payload, checks bundle consistency, uploads `proofgate-evidence` as an artifact, and posts `bundle.md` only with `comment: true`. In the private test repo, manual dispatch run `49727599037` (issue #1 payload, no `comment`) produced a `reproduced` bundle with `patch_check.passed=true`, uploaded artifact `proofgate-demo-49727599037-1` and left issue comments at **0**; label run `49727736768` (label `proofgate:verify`) uploaded artifact `proofgate-demo-49727736768-1`, downloaded and verified as a valid bundle (`ef523ec8…`), and posted opt-in comment `7760509198`. The demo workflow and caller docs are in [`.github/workflows/proofgate-demo.yml`](.github/workflows/proofgate-demo.yml) and [docs/github-action.md](docs/github-action.md). |
| PG-108 — Fixtures and docs | **Done — live-validated** | Report fixtures, sealed example bundle, quickstart, architecture, threat model, action docs and roadmap status exist. A standalone synthetic vulnerable checkout project and patch live in [`examples/demo/`](examples/demo/README.md); `run-demo.sh` creates two real commits, verifies with signing, checks before/after logs and verifies the signed bundle. The Docker live-checks job ran it on a clean `ubuntu-latest` runner in CI run `49727981153` (job ~36s, demo passed). The manual quickstart path is also covered by the live CLI tests. Local Windows 10 1909 still cannot run Docker Desktop. |
| PG-109 — Hybrid algorithm-agile signatures | **Done** | Added optional hybrid `ed25519+ml-dsa-65` scheme alongside default `ed25519`: both signatures required (AND composition), domain-separated signing message and key IDs, 3373-byte concatenated signature, strict two-block PEM key files via `keygen --scheme hybrid`, fail-closed scheme/key mismatch and malformed-key rejection. Schema `0.1.0` `scheme` enum extended additively; older binaries reject the new value. Documented in [docs/signatures.md](docs/signatures.md); tests cover key round-trip/format rejection, sign/verify, either-component corruption, truncation/relabeling, cross-scheme keys, wrong-key, tamper and CLI end-to-end. Run locally with `go test -race ./...`, `go vet ./...`, `gofmt -l .` clean; CI run `49739276951` passed both Go checks and live Docker checks. |
| PG-110 — Sandbox image sources and explicit pull (FR-02) | **Done — live-validated in CI** | Added operator-supplied image sources: prebuilt digest-pinned image (default local-only), explicit `--pull` for `repo@sha256:...`, Dockerfile + build context, Compose service build or digest-pinned image, and a strict devcontainer.json subset (`image`, `build {dockerfile,context,target}`, single `dockerComposeFile` + `service`). Reports cannot supply build paths. Built image IDs and requested digests are recorded in `subject.base_image_digest`. Builds run through the Docker CLI as argv with `--network=none` by default (`--allow-build-network` is explicit opt-in), no build args/secrets/SSH, `--pull=false`, a configurable `build_timeout_seconds` (default 600), and bounded/redacted `logs/build.log` artifacts. Malformed/unsupported/ambiguous definitions return `needs_information` (exit 3) with no bundle; pull/build failures return operational error (exit 1). Unit tests use a fake Docker CLI; CI run [`49880338557`](https://github.com/kdsmith18542/proofgate/actions/runs/49880338557) passed both jobs on `main`, with the Docker live-checks job running real Dockerfile, Compose and devcontainer builds (`TestLiveCLIImageBuild`, 2.93s) on Docker 29.4.2 with the digest-pinned `alpine` image. See [docs/architecture.md](docs/architecture.md), [docs/threat-model.md](docs/threat-model.md) and [ADR 0003](docs/decisions/0003-sandbox-image-builds-and-pull.md). |
| PG-402 — Stronger isolation profiles (gVisor/runsc, rootless Docker, custom runtime) | **Done — fake-Docker tests; live stronger-isolation backends not installed in CI** | Strict `isolation` config (default `docker`) and `--isolation docker|docker_rootless|gvisor|other` plus `--container-runtime NAME`, all fail closed on invalid combinations/values. `gvisor` maps to Docker runtime `runsc`; `other` requires `container_runtime` (for example `kata-runtime`) and records `environment.isolation: other`; `docker_rootless` queries `docker info --format '{{json .SecurityOptions}}'` and requires `name=rootless` without adding `--runtime`. Before snapshots/image work/assistant calls/runs, requested runtimes are checked with `docker info --format '{{json .Runtimes}}'` and rootless state with SecurityOptions; missing/malformed/daemon errors or runners that cannot verify fail operationally (exit 1, no bundle) with no silent fallback. Verification and assistant-run sandbox specs receive `--runtime=<name>` as one safe argv element where applicable; default `docker` behavior/argv is unchanged. Bundles record accurate `environment.isolation` and profile-specific limitations (gVisor/rootless defense-in-depth; custom runtime registry verified but not attested). Image builds remain on the Docker builder. Unit/CLI tests use fake Docker CLI/runners to cover runtime/rootless preflight, missing/malformed runtime/security options, fail-closed runners, invalid flags/config, argv propagation, assistant sandbox propagation and recorded environment/limitations. Live gVisor/rootless/Kata execution remains out of scope in CI. CI run [`49902047513`](https://github.com/kdsmith18542/proofgate/actions/runs/49902047513) passed **Go checks**; its **Docker live checks** job was blocked at `alpine` pull by Docker Hub 429/auth errors (prior run `49893579267` passed). See [ADR 0005](docs/decisions/0005-stronger-isolation-profiles.md) and [ADR 0006](docs/decisions/0006-rootless-and-custom-runtime-isolation.md). |
| PG-111 — Signing key rotation and revocation | **Done — local generated-key tests** | `bundle verify` accepts repeatable `--public-key FILE` flags for rotation: every supplied key is validated (malformed key fails closed), single-key/no-revocation behavior is unchanged, signature key_id selects matching keys, key_id-less signatures try only supplied keys of the same scheme (never cross-scheme), and output reports the key that verified. Fail-closed revocation via repeatable `--revoked-key-id HEX` or bounded `--revoked-keys-file FILE` (one 64-lowercase-hex id per line, blank/# comments ignored); revocation flags require a public key, reject malformed entries, and reject bundles whose signature key_id is revoked or whose verifying key's computed key id is revoked (even without key_id). Trust/revocation metadata remains operator-supplied; bundles are not rewritten/re-signed; schema 0.1.0 unchanged. Tests cover Ed25519 and hybrid rotation, wrong/duplicate/malformed key sets, cross-scheme rejection, key_id-less revocation, revocation file parsing/errors and CLI exit/output behavior. CI run [`49941137688`](https://github.com/kdsmith18542/proofgate/actions/runs/49941137688) passed both jobs on `main`. See [ADR 0008](docs/decisions/0008-signing-key-rotation-and-revocation.md) and [docs/signatures.md](docs/signatures.md). |
| PG-202 — Policy gate and reporter follow-up | **Done — live-validated** | Declarative strict YAML policy (`internal/policy`, [examples/policy.yml](examples/policy.yml)) maps all four verdicts to `triage`, `follow_up` or `manual_review`, validates labels and non-accusatory messages, and fails closed on unknown fields/verdicts/actions. `proofgate policy validate|evaluate` supports text/JSON and evaluates `needs_information` without a bundle. The action accepts opt-in `policy`, applies labels, posts follow-up messages, and routes bundle-less exit 3. Live: label run `49729179799` applied `proofgate:triaged` to reproduced issue #1 with no new comment; run `49729183838` routed missing-evidence issue #2 (exit 3, no bundle/artifact) to `proofgate:needs-evidence` plus non-accusatory follow-up comment `7760709847`. See [docs/policy.md](docs/policy.md) and [docs/github-action.md](docs/github-action.md). |
| PG-203 — Local history, retention and hardening | **Done** | Pure-Go SQLite store (`internal/history`, `modernc.org/sqlite`, schema v1) records only verification metadata (repo, commits, report SHA-256 fingerprint, bundle ID, verdict, patch outcome, timestamps, bundle path) — never report text, logs, secrets or env. `proofgate history list/show/prune` queries by repo, fingerprint, verdict, date and limit; `--json` supported. Config `history_path`/`retention_days`; automatic row-only pruning (default 90 days); `--no-history`; history failures warn without losing the bundle. Tests cover filters, persistence, retention, metadata-only DB and canary-token exclusion; existing evidence tests cover redaction and capped/truncated logs. A follow-up shared-redaction slice (`internal/redact`, ADR 0007) expanded best-effort patterns (Slack/Discord webhooks, GitLab/Slack/Stripe/Google/npm/PyPI/SendGrid/JWT, more sensitive assignment keys) and applies them to sandbox/build/pull/assistant error tails as well as stored logs; unit tests cover each pattern, unchanged controls and idempotence. CI run `49730242608` passed the full race suite and live Docker checks with the new store. See [docs/history.md](docs/history.md) and [ADR 0007](docs/decisions/0007-shared-redaction-hardening.md). |
| PG-401 — Optional agent-assisted completion (FR-09) | **Done — mocked-endpoint tests** | Off-by-default `proofgate verify|patch-check --assist` completes a missing report recipe using an operator-supplied OpenAI-compatible chat-completions endpoint, model and BYO API-key file. Requires explicit `--assist` plus a strict YAML allowlist policy (`version`, `enabled: true`, exact `allow_report_sources`/`allow_repositories`, `max_steps` 1–10, `request_timeout_seconds` 1–300); unknown fields/disabled policies/empty lists fail closed. Endpoint must be HTTPS or loopback HTTP; embedded credentials, redirects, environment proxies and key leakage are refused; request/response/content sizes and timeouts are bounded. Model output is untrusted strict JSON (`run`/`recipe`/`stop`); invalid actions/recipes are rejected and returned for correction. Every `run` command executes only via the hardened Docker sandbox (`--network=none`, no host execution/network override), then the proposed recipe is validated and verified deterministically through the normal pipeline. All actions are redacted best-effort and logged to a mode-0600 standalone file (default `<--out or output_dir>/assist.log` or `--assist-log`), including on stop/API failure, and as `logs/assist.log` in the bundle; a mandatory bundle limitation records assistant use. Stop/no recipe within `max_steps` returns `needs_information` with no bundle; model/transport failure returns exit 1. Reports with an existing recipe skip the model. Tests cover policy/client validation, mocked HTTP endpoint, agent loop/redaction/limits/truncation, CLI flow/artifacts/errors and decoy key/canary exclusion; no real external provider is called. CI run [`49893143807`](https://github.com/kdsmith18542/proofgate/actions/runs/49893143807) passed both jobs on `main` (Go checks 1m44s, Docker live checks 40s). See [ADR 0004](docs/decisions/0004-optional-agent-assisted-completion.md), [docs/architecture.md](docs/architecture.md) and [docs/threat-model.md](docs/threat-model.md). |

**Checks run locally (2026-12-16):** `go test -race ./...`, `go vet ./...`, `gofmt -l .` and `go run ./cmd/proofgate verify --help` are clean with Go 1.27.5 and a portable C compiler for `-race`. Local checks cannot run Docker on this host; live Docker behavior is checked in CI. These checks were repeated after PG-109 added the hybrid signature scheme and the pinned `github.com/cloudflare/circl` dependency, after the module/toolchain baseline was upgraded from Go 1.26.0 to Go 1.27.5, after PG-110 added `internal/imagebuild`, image-source CLI/config fields, build-log evidence artifacts and tests (including fake-Docker pull/build/bound/timeout tests), after PG-401 added `internal/assist`, optional ingestion of a missing recipe, policy/client/agent/CLI tests (mocked local HTTP endpoint and fake sandbox), and `logs/assist.log` evidence support, after PG-402 added the `isolation`/`container_runtime` config/flags, runtime and rootless preflight, and fake-Docker/fake-runner gVisor/rootless/custom-runtime tests, and after the final hardening/prep pass added shared `internal/redact`, key rotation/revocation, opt-in live isolation test, validation drafts and ECR-mirrored CI pulls. Local checks remain clean; CI run `49941137688` passed both jobs on `main` (Go checks 2m31s, Docker live checks 51s).

**Remote and CI (2026-12-16):** the repository is pushed as a private GitHub repo at [`kdsmith18542/proofgate`](https://github.com/kdsmith18542/proofgate). Latest CI run [`49941137688`](https://github.com/kdsmith18542/proofgate/actions/runs/49941137688) passed both jobs on `main`: **Go checks** (2m31s) and **Docker live checks** (51s) after switching the test-image pull to `public.ecr.aws/docker/library/alpine:3.20`, which avoids the Docker Hub anonymous rate-limit/auth errors that blocked `49899990458` and `49902047513`. Earlier CI runs [`49893143807`](https://github.com/kdsmith18542/proofgate/actions/runs/49893143807) (PG-401 assistant), [`49880338557`](https://github.com/kdsmith18542/proofgate/actions/runs/49880338557) (PG-110 image sources), [`49739276951`](https://github.com/kdsmith18542/proofgate/actions/runs/49739276951) (PG-109 hybrid signatures) and [`49742873239`](https://github.com/kdsmith18542/proofgate/actions/runs/49742873239) (Go 1.27.5) all passed both jobs. The action demo was exercised by manual dispatch (`49727599037`, `49730497614` post-history recheck) and issue-label trigger (`49727736768`); policy routing by runs `49729179799` (reproduced/triage) and `49729183838` (needs_information/follow-up). Also see [ADR 0002](docs/decisions/0002-private-github-remote-and-docker-host.md), [ADR 0003](docs/decisions/0003-sandbox-image-builds-and-pull.md) and [ADR 0004](docs/decisions/0004-optional-agent-assisted-completion.md). The current Windows 10 1909 host cannot install Docker Desktop without an OS update and an elevated install, so local live Docker runs remain unavailable and no system features were changed.

**Immediate next steps / remaining manual or deferred items:** P1 policy gate, local history, algorithm-agile hybrid signatures plus rotation/revocation, shared redaction hardening, FR-02 sandbox image builds/explicit pull, FR-09 optional agent-assisted completion, PG-402 isolation profiles (gVisor/runsc, rootless Docker, custom daemon runtime such as Kata) and Phase 0 preparation drafts (interview guide, report-labelling protocol/template, landing-page copy, schema-review guide in `validation/`) are delivered. Items that require human decisions, external services/credentials or dedicated hosts remain: Phase 0 interviews/labelled real reports/signups/schema review/pilot and paid signals (PG-001..PG-005; execution blocked on people/consent, not code), real-host Docker demo and opt-in live stronger-isolation checks (`TestLiveStrongerIsolation` with `runsc`/rootless/Kata; current Windows 1909 host has no Docker Desktop), live assistant-provider verification (needs operator endpoint/key), hosted multi-tenant/platform API (FR-11/PG-404 deferred; non-goal day one and needs owner decision), policy-driven issue state changes beyond labels/comments (auto-close forbidden), cosign/Sigstore backends, HSM storage, timestamping/transparency logs and direct Kubernetes/direct-Firecracker execution or runtime attestation. Intentionally out of scope for FR-02 for now: devcontainer features/lifecycle commands/mounts, Compose runtime settings and multi-file overrides, build args/secrets/SSH, implicit image pulls and image provenance/SBOM checks. Intentionally out of scope for FR-09 for now: built-in providers/model SDKs, streaming or arbitrary tool APIs, host-file access, network override for agent commands, real external-provider calls in CI, and automatic application outside reviewable verification. Validation (interviews, labelled reports, pilots, paid signals) is still the gating dependency for public launch. For local live runs, use a supported Docker Desktop host (Windows 10 22H2+/11 or Linux/macOS) or run the opt-in `TestLive*` tests against a Docker daemon.

## Phase 0 — Validation (weeks 0–2)

### PG-001 — Interview kit and 15 interviews

- **Priority:** P0 · **Owner:** founder · **Depends on:** none
- **Work:** Write a 20-minute interview script for maintainers, bug-bounty/VDP leads and AppSec leads. Ask for the last 10 AI-generated reports, time spent, current triage process, trust requirements and budget owner. Do not pitch features until the end.
- **Acceptance:** 15 completed interview notes; at least 10 maintainers; 3 VDP/bug-bounty; 2 AppSec. A summary identifies the top three pain points and current workarounds.
- **Preparation draft:** [`validation/interview-guide.md`](validation/interview-guide.md) (script, role probes, notes template, signal definitions). Execution/notes remain outstanding.

### PG-002 — Collect and label 20 real reports

- **Priority:** P0 · **Owner:** founder · **Depends on:** PG-001 contacts
- **Work:** Obtain 20 anonymized AI-generated reports with ground truth (confirmed/reproduced vs. not confirmed/incomplete). Label each with expected verdict and whether a reproducer exists.
- **Acceptance:** 20 labelled reports; at least 10 with usable reproducers; no secrets or reporter PII retained without consent.
- **Preparation draft:** [`validation/report-labelling-guide.md`](validation/report-labelling-guide.md) and [`validation/report-labelling-template.csv`](validation/report-labelling-template.csv). No real reports collected yet.

### PG-003 — Landing page and waitlist

- **Priority:** P1 · **Owner:** founder · **Depends on:** none
- **Work:** One page explaining “No reproducible proof, no triage”; waitlist form; link to a short problem write-up.
- **Acceptance:** Page live; at least 25 qualified sign-ups or interview referrals by end of week 2.
- **Preparation draft:** [`validation/landing-page-copy.md`](validation/landing-page-copy.md) (page/problem copy and waitlist fields). Page hosting and sign-up collection remain outstanding.

### PG-004 — Evidence format review

- **Priority:** P1 · **Owner:** founder · **Depends on:** PG-001
- **Work:** Review the draft evidence-bundle schema with 3 maintainers/platform people. Ask what they would trust and what is missing.
- **Acceptance:** Written feedback; schema revised or explicitly accepted as v0.1.0.
- **Preparation draft:** [`validation/schema-review-guide.md`](validation/schema-review-guide.md) (walkthrough questions, feedback template, decision rubric). Review sessions and written decision remain outstanding.

### PG-005 — Go/no-go review

- **Priority:** P0 · **Owner:** founder · **Depends on:** PG-001..PG-004
- **Work:** Decide whether to proceed, narrow (e.g., start with bug-bounty platforms only), or stop.
- **Acceptance:** Written decision with evidence. Proceed only if the gate in README/SPEC is met. If not met, keep the open-source schema and do not invest in the full MVP.

## Phase 1 — MVP (weeks 3–6/8)

### PG-101 — CLI skeleton and config

- **Priority:** P0 · **Depends on:** Phase 0 go
- **Work:** `proofgate` CLI with `verify`, `patch-check`, `version`; YAML config; clear exit codes; no telemetry.
- **Acceptance:** `go build ./...`, `go vet ./...`, `go test -race ./...` pass; `proofgate verify --help` documents inputs.

### PG-102 — Report ingestion

- **Priority:** P0 · **Depends on:** PG-101
- **Work:** Markdown and JSON report parsers; GitHub advisory/issue payload support; store source URL/hash and normalized claim.
- **Acceptance:** Three fixture reports parse to the same claim model; malformed input fails with a clear message.

### PG-103 — Docker sandbox runner

- **Priority:** P0 · **Depends on:** PG-101
- **Work:** Ephemeral container creation; image digest capture; non-root user; read-only root; no network default; CPU/memory/time limits; cleanup; clear errors for Docker unavailable.
- **Acceptance:** Tests prove network is blocked by default, secrets are not passed, and cleanup happens after both success and failure.

### PG-104 — Recipe execution and runs

- **Priority:** P0 · **Depends on:** PG-103
- **Work:** Shell and `go_test` recipes; run once or N times; timeouts; capture exit code, duration, log excerpt/hash; record flaky/conflicting results.
- **Acceptance:** Demo repo produces expected outcomes for a passing test, a failing test and a timeout; every run is recorded.

### PG-105 — Verdict engine

- **Priority:** P0 · **Depends on:** PG-104
- **Work:** Implement verdict rules, patch comparison, mandatory limitations, and tests for all transitions.
- **Acceptance:** Unit tests cover reproduced, not_reproduced, needs_information, inconclusive; a patch that does not change the outcome cannot be marked passed.

### PG-106 — Evidence bundle and signing

- **Priority:** P0 · **Depends on:** PG-105
- **Work:** Build JSON matching `schemas/evidence-bundle.schema.json`; hash artifacts/logs; optional Ed25519 signing; Markdown summary.
- **Acceptance:** Example validates against the schema; verifier detects tampered JSON; bundle id is deterministic for the same run inputs.

### PG-107 — GitHub Action

- **Priority:** P0 · **Depends on:** PG-106
- **Work:** Composite/action wrapper; trigger on label or manual dispatch; upload artifact; optional opt-in comment.
- **Acceptance:** Demo workflow runs end to end on a test repository; no comment by default; artifact is available.

### PG-108 — Fixtures and docs

- **Priority:** P0 · **Depends on:** PG-101..PG-107
- **Work:** Deliberately vulnerable demo project, synthetic reports, quickstart, threat model and limitations page.
- **Acceptance:** A new user can run the demo on a clean machine in under 15 minutes using the quickstart.

### PG-109 — Algorithm-agile hybrid signatures

- **Priority:** P1 · **Depends on:** PG-106
- **Work:** Keep the existing `ed25519` scheme; add optional hybrid `ed25519+ml-dsa-65` signing/verification (AND composition, domain-separated signing message and key IDs, strict two-block key files, `keygen --scheme hybrid`). Never hand-roll PQC primitives.
- **Acceptance:** Sign/verify round-trip for both schemes; corrupting either hybrid component, truncating/relabeling the signature, mismatching schemes or keys, or tampering with covered fields fails closed; schema/example/docs updated. Done (2026-12-16); see [docs/signatures.md](docs/signatures.md).

### PG-110 — Sandbox image sources and explicit pull (FR-02)

- **Priority:** P0 · **Depends on:** PG-103
- **Work:** Accept prebuilt digest-pinned images, explicit digest-pinned pulls, operator-supplied Dockerfiles plus contexts, Compose service definitions, and a strict devcontainer.json subset. Record the resolved image digest/ID, keep build network disabled by default, pass no host secrets or build args, bound and redact build logs, and fail closed on malformed/unsupported definitions.
- **Acceptance:** The built/selected image identity is recorded in the bundle; network is disabled by default for build steps and verification containers; no host secrets are passed; malformed definitions produce clear `needs_information` errors and failed builds/pulls produce clear operational errors with no bundle. Done (2026-12-16); see [docs/architecture.md](docs/architecture.md), [docs/threat-model.md](docs/threat-model.md) and [ADR 0003](docs/decisions/0003-sandbox-image-builds-and-pull.md).

### PG-111 — Signing key rotation and revocation

- **Priority:** P1 · **Depends on:** PG-109
- **Work:** Support multiple trusted public keys during key rotation and local, fail-closed revocation lists without changing evidence schema 0.1.0; keep single-key verification behavior stable and preserve scheme isolation.
- **Acceptance:** Old/new Ed25519 and hybrid keys verify according to signature key_id/scheme; wrong, malformed or cross-scheme key sets fail closed; revoked signature or verifying key IDs are rejected including key_id-less signatures; malformed revocation inputs fail closed; docs/tests cover the rotation workflow. Done (2026-12-16); see [docs/signatures.md](docs/signatures.md) and [ADR 0008](docs/decisions/0008-signing-key-rotation-and-revocation.md).

## Phase 2 — Private beta (weeks 7–8)

### PG-201 — Design-partner onboarding

- **Priority:** P0 · **Depends on:** Phase 1
- **Work:** Onboard 3–5 maintainers; run their real reports; measure time before/after; collect trust feedback.
- **Acceptance:** At least 3 partners complete a live verification; 100+ reports processed across partners.

### PG-202 — Policy gate and reporter follow-up

- **Priority:** P1 · **Depends on:** PG-105
- **Work:** Configure accepted verdicts, labels, and a non-accusatory “needs evidence” template.
- **Acceptance:** A report without evidence can be routed to a follow-up state; a reproduced report can be labeled for triage.

### PG-203 — History and redaction hardening

- **Priority:** P1 · **Depends on:** PG-106
- **Work:** Local SQLite history; secret redaction; artifact size caps; retention config.
- **Acceptance:** Canary tokens do not appear in output; history queries work; oversize artifacts are handled.

### PG-204 — Beta write-up and go/no-go

- **Priority:** P0 · **Depends on:** PG-201..PG-203
- **Work:** Publish an anonymized learnings note; decide whether sales assumptions hold.
- **Acceptance:** Written decision; proceed only if false-verdict rate and partner satisfaction meet target and a paid path exists.

## Phase 3 — Launch and paid pilots (weeks 9–12)

### PG-301 — Open-source launch

- **Priority:** P0
- **Work:** Public repository, README, license choice, docs, launch post; invite platform/foundation conversations.
- **Acceptance:** Public repo live; 30 repositories enabled the Action or 30 active beta repos; 250 reports processed.

### PG-302 — Team tier and payment path

- **Priority:** P1
- **Work:** Pricing page, checkout for the Team tier, invoicing path for enterprise pilots. Do not build multi-tenant hosting yet.
- **Acceptance:** A team can sign up and pay without manual work, or two paid pilot invoices are issued.

### PG-303 — Platform/foundation pilot

- **Priority:** P0
- **Work:** Offer one bug-bounty platform/VDP or foundation a verification-gate pilot using the API or Action.
- **Acceptance:** One signed pilot/LOI or a clear written decline with reasons.

### PG-304 — Sponsor/seat program

- **Priority:** P2
- **Work:** Package free/subsidized seats for open-source projects and apply to appropriate security/open-source funding programs.
- **Acceptance:** At least one application submitted; no dependency on it for survival.

## Post-MVP backlog

- PG-401 optional BYO-model agent-assisted reproduction (sandboxed, opt-in, audited) — **Done (2026-12-16) as a narrow slice**: `--assist`, strict allowlist policy, BYO OpenAI-compatible endpoint/key file, sandbox-only commands with network disabled, deterministic verdict, standalone + bundle action logs; mocked-endpoint/fake-sandbox tests. See the implementation status row and [ADR 0004](docs/decisions/0004-optional-agent-assisted-completion.md).
- PG-402 stronger isolation (gVisor/Firecracker) for hosted/paid runners — **Done (2026-12-16) as a narrow slice**: opt-in `isolation: docker_rootless|gvisor|other` (+ `container_runtime`, e.g. `kata-runtime`) with fail-closed runtime/rootless preflights, no fallback, recorded `environment.isolation`, honest limitations, and application to verification and assistant sandbox runs; direct Firecracker/Kubernetes execution, backend configuration and runtime attestation remain open. See [ADR 0005](docs/decisions/0005-stronger-isolation-profiles.md) and [ADR 0006](docs/decisions/0006-rootless-and-custom-runtime-isolation.md).
- PG-403 C/C++ build recipes and fuzzing-harness integration.
- PG-404 platform API with tenancy, auth, SLA and audit logs.
- PG-405 SSO/SCIM and enterprise reporting.
- PG-406 reporter-reputation/credibility protocol (privacy-preserving; no public shaming).
- PG-407 hosted team dashboard.
- PG-408 GitHub App installation flow.

## Definition of done for code tickets

- Tests added and passing with `go test -race ./...`; `go vet ./...` clean.
- No network access by default in any path that executes untrusted code.
- New behavior is documented; schema changes are versioned and examples updated.
- Security implications considered and noted in the ticket/PR.
- No secrets or reporter PII in logs or fixtures.

## Kill / pivot criteria

- After Phase 0: fewer than 3 maintainer pilot commitments or no paid-buyer signal → do not build the MVP; consider keeping the format as an open-source project or narrowing to a single platform.
- After Phase 2: false-verdict rate above 5%, or no partner will pay and no platform will pilot → stop and reassess whether the problem is better served as a feature inside a platform.
- If a large platform offers free, cross-vendor verification with an open schema → integrate/partner rather than compete head-on.
