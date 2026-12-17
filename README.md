# ProofGate — Workspace

**Working title:** ProofGate (placeholder) · **Status:** Early Go MVP development started; Phase 0 validation still open · **Updated:** 2026-12-16

> “No reproducible proof, no triage.”

ProofGate is a vendor-neutral verification gate for AI-found vulnerability reports. It takes an incoming report, runs the claimed reproducer in an isolated environment against the vulnerable and patched revisions, and emits a signed evidence bundle with an explicit verdict. Human triage starts only after that gate.

## Current state

- **Validation: not complete.** The owner explicitly directed development to start on 2026-12-15, overriding the Phase 0 gate without marking it passed. Interviews, labelled reports, pilot commitments and paid-buyer signals remain open. See [ADR 0001](docs/decisions/0001-owner-override-phase-0.md). The validation gate and kill criteria still apply.
- **Phase 1 P0 and selected P1 work exists.** Local git history contains PG-101 (CLI + config), PG-102 (report ingestion), PG-103 (Docker sandbox), PG-104 (recipe execution), PG-105 (verdict engine), PG-106 (evidence + Ed25519 signing), PG-107 (GitHub Action), PG-108 (demo + quickstart), PG-109 (algorithm-agile hybrid Ed25519 + ML-DSA-65 signing), PG-110 (sandbox image builds and explicit digest-pinned pull), PG-202 (policy gate + reporter follow-up) and PG-203 (SQLite history + retention).
- **Docker boundary: implemented and live-validated in CI.** Unit tests use an injected fake Docker CLI, and the GitHub Actions **Docker live checks** job runs the real sandbox and signed CLI flow on Ubuntu with Docker 29.4.2 and a pinned Alpine image mirrored on public ECR. It proves network isolation, no host-environment leakage, non-root/read-only isolation, timeout cleanup, `reproduced`/`not_reproduced`/`inconclusive` paths and signature verification. The same job runs the deliberately vulnerable demo end to end and live-tests explicit Dockerfile/Compose/devcontainer image builds; CI run [`49941137688`](https://github.com/kdsmith18542/proofgate/actions/runs/49941137688) passed both jobs after switching the test-image pull to the ECR mirror to avoid Docker Hub anonymous rate limits.
- **Sandbox image sources (FR-02): implemented.** The image can be a prebuilt digest-pinned reference chosen with `--image` (local only unless `--pull` is passed), an operator-supplied Dockerfile plus context, a selected service in a Compose YAML file, or a strict `devcontainer.json` subset. Malformed/unsupported definitions exit `3` (`needs_information`) with no bundle; pull/build failures exit `1`. The resulting local image ID (built images) or requested digest (prebuilt/pulled) is recorded as `subject.base_image_digest`. Build `RUN` steps use `--network=none` by default, no build args/secrets/SSH are passed, and bounded/redacted output is stored as `logs/build.log`. Reports never supply build paths, and the report's `subject.base_image` is ignored unless the operator passes `--use-report-image` (local only, never pulled, recorded as a limitation). See [docs/architecture.md](docs/architecture.md) and [docs/threat-model.md](docs/threat-model.md).
- **Optional agent-assisted completion (FR-09/PG-401): implemented, off by default.** `proofgate verify|patch-check --assist` can ask an operator-supplied OpenAI-compatible model endpoint (BYO key file) to propose a missing recipe after a strict YAML allowlist policy authorizes the report source and exact repository. Model output is untrusted JSON actions only; every `run` command executes through the existing hardened Docker sandbox with network disabled, and an assistant stop/no recipe yields `needs_information` with no bundle. All actions are logged (standalone mode-0600 file plus `logs/assist.log` artifact), the API key is never logged or sent to the sandbox, and the core verification path remains model-free. See [ADR 0004](docs/decisions/0004-optional-agent-assisted-completion.md), [docs/architecture.md](docs/architecture.md) and [docs/threat-model.md](docs/threat-model.md).
- **Stronger isolation profiles (PG-402): opt-in.** `isolation` config or `--isolation` selects `docker` (default), `docker_rootless`, `gvisor` (Docker runtime `runsc`) or `other` with `container_runtime` (for example `kata-runtime`). Requested runtime or daemon rootless state is verified before any run and fails closed with exit 1 and no bundle, with no silent fallback. Bundles record the schema isolation value and an honest limitation; verification and assistant sandbox commands use the selected runtime (`--runtime=...` where applicable). Default remains `isolation: docker`; image builds still run on the Docker builder. Unit tests use a fake Docker CLI; no live gVisor/rootless/Kata runtime is installed in CI. An opt-in live check (`TestLiveStrongerIsolation`) is available on hosts with those backends. Latest CI run [`49941137688`](https://github.com/kdsmith18542/proofgate/actions/runs/49941137688) passed both jobs. See [ADR 0005](docs/decisions/0005-stronger-isolation-profiles.md), [ADR 0006](docs/decisions/0006-rootless-and-custom-runtime-isolation.md) and [docs/threat-model.md](docs/threat-model.md).
- **GitHub Action: live-validated.** The root [action.yml](action.yml) builds ProofGate, verifies a report or fetched issue payload, checks bundle consistency, uploads the evidence artifact, and posts `bundle.md` only when `comment: true`. In the private test repo a manual dispatch produced an artifact with **no comment**; labeling issue #1 `proofgate:verify` ran the action again and posted the opt-in comment. See [docs/github-action.md](docs/github-action.md).
- **Policy routing: live-validated.** [examples/policy.yml](examples/policy.yml) routes `reproduced` to `proofgate:triaged` and missing evidence to `proofgate:needs-evidence` plus a non-accusatory follow-up. In the private repo, label runs on issue #1/#2 applied the triage label and, for a no-recipe report (exit 3, no bundle), posted only the follow-up comment. Unknown verdicts/fields/actions fail closed. See [docs/policy.md](docs/policy.md).
- **Local history: SQLite-backed.** Each completed verification records metadata (repo, commits, report fingerprint, bundle ID, verdict, patch outcome, bundle path) in `.proofgate/history.db`; report text, logs and secrets are never stored there. `proofgate history list|show|prune` supports repository/fingerprint/verdict/date queries and row-only retention. See [docs/history.md](docs/history.md).
- **Signing: algorithm-agile with local key rotation/revocation.** Signatures can be classical Ed25519 (default) or the hybrid `ed25519+ml-dsa-65` scheme (`proofgate keygen --scheme hybrid`), an AND composition where both the Ed25519 and ML-DSA-65 signatures must verify. Keys and signatures are domain-separated, scheme mismatches and malformed hybrid keys fail closed, and neither component is accepted as a fallback. `bundle verify` accepts repeatable `--public-key` flags for rotation and fail-closed `--revoked-key-id`/`--revoked-keys-file` revocation lists (including key_id-less signatures). See [docs/signatures.md](docs/signatures.md) and [ADR 0008](docs/decisions/0008-signing-key-rotation-and-revocation.md).
- **Redaction hardening (FR-08 continuation): shared best-effort redactor.** `internal/redact` now redacts expanded token/webhook/JWT/sensitive-assignment patterns across evidence logs, standalone assistant logs, Docker sandbox/daemon errors, image build/pull error tails and assistant HTTP error details. Redaction remains best effort, not a guarantee; see [ADR 0007](docs/decisions/0007-shared-redaction-hardening.md) and [docs/threat-model.md](docs/threat-model.md).
- **Machine-readable contract:** evidence-bundle schema `0.1.0` and a generated, sealed example bundle with Markdown summary and log artifacts under [`examples/`](examples/README.md).
- **Repository and CI:** private GitHub repository at [`kdsmith18542/proofgate`](https://github.com/kdsmith18542/proofgate), `origin/main` pushed, and both GitHub Actions jobs (`Go checks`, `Docker live checks`) pass. CI run [`49941137688`](https://github.com/kdsmith18542/proofgate/actions/runs/49941137688) covers redaction hardening, key rotation/revocation, validation prep and the ECR-mirrored live Docker/test image pull; earlier runs cover the assistant (`49893143807`), image sources (`49880338557`), hybrid signatures (`49739276951`) and Go 1.27.5 upgrade (`49742873239`). Creation and private visibility are recorded in [ADR 0002](docs/decisions/0002-private-github-remote-and-docker-host.md). No release, license or telemetry.
- **Local Docker host:** native Docker Desktop is not installable on the current Windows 10 build 1909 host without an OS update and an elevated install. No system features were changed; live checks run in GitHub Actions instead. Details are in [ADR 0002](docs/decisions/0002-private-github-remote-and-docker-host.md).

## What is implemented

| Area | Status |
|---|---|
| `proofgate verify`, `patch-check`, `bundle verify`, `policy validate/evaluate`, `history list/show/prune`, `keygen`, `version` | Implemented with documented exit codes; history adds a pure-Go SQLite driver; `verify`/`patch-check` accept optional image-preparation and opt-in assistant flags. |
| Strict YAML config (`proofgate.yml`) | Implemented with safe defaults and rejection of unknown/out-of-range keys. |
| Report ingestion | Normalized JSON, Markdown, exported GitHub issue payload, exported GitHub advisory payload. No URL fetching; 4 MiB cap; strict metadata. |
| Recipe normalization | `shell`, `go_test`, `command` argv recipes; runs 1–50; defaults and validation. |
| Git snapshots | `git archive` of resolved commits into safe, read-only temp snapshots; no working-tree checkout; traversal/link rejection and limits. |
| Docker sandbox | Ephemeral container, `--network=none`, `--read-only`, non-root `65534:65534`, all caps dropped, no-new-privileges, CPU/memory/PID/tmpfs/log limits, `--pull=never`, fixed container env only, no Docker socket, timeout cleanup. Live-tested in CI. Optional isolation profiles: `docker_rootless` verifies daemon rootless SecurityOptions; `gvisor` requires/uses Docker `runsc`; `other` requires/uses `container_runtime` (e.g. `kata-runtime`); all fail closed with no fallback and record `environment.isolation`. |
| Sandbox image sources | Prebuilt digest-pinned `--image`; explicit `--pull` of that `repo@sha256:...` image; report-named image only with `--use-report-image` (local only, never pulled); operator-supplied Dockerfile/context (`--dockerfile`/`--build-context`); Compose service build or image (`--compose-file`/`--compose-service`); strict devcontainer.json subset (`--devcontainer`). Builds record the local image ID, run with `--network=none` by default, pass no build args/secrets/SSH, and write bounded/redacted `logs/build.log`. Malformed/unsupported definitions are `needs_information`; pull/build failures are operational errors. |
| Optional agent-assisted completion | Off-by-default `--assist` for reports missing a recipe; requires strict YAML policy allowlist (`--assist-policy`), OpenAI-compatible endpoint (`--assist-endpoint`, HTTPS or loopback HTTP), model and BYO key file; no redirects/proxy/key leakage; model returns strict JSON `run`/`recipe`/`stop` actions; all sandbox commands use the hardened runner with network disabled; bounded/redacted standalone plus bundle `logs/assist.log`; deterministic verdict and assistant-used limitation; core path never calls a model. |
| Verdict engine | Deterministic exit-code classification; `reproduced`, `not_reproduced`, `needs_information`, `inconclusive`; explicit patch-check rules; mandatory limitations. |
| Evidence bundles | Schema validation against embedded 0.1.0, redacted bounded log artifacts (including optional `logs/build.log` and `logs/assist.log`), deterministic `bundle_id`, Ed25519 or hybrid Ed25519 + ML-DSA-65 signing/verification (AND composition, fail-closed scheme matching), multi-key rotation and fail-closed revocation verification, Markdown summary, safe writes. Shared `internal/redact` patterns also sanitize sandbox/imagebuild/assistant error output (best effort). |
| GitHub Action | Composite [action.yml](action.yml): report path or fetched issue/PR payload, digest-pinned image input, optional signing/config/runs, bundle consistency check, artifact upload, opt-in comment (off by default), optional policy routing (labels + follow-up), verdict/exit-code/policy outputs. Live-verified via manual dispatch and label triggers. |
| Demo | Synthetic vulnerable checkout + patch + reproducer under [examples/demo](examples/demo/README.md); `run-demo.sh` builds the CLI, makes real commits, signs a verification and verifies the bundle. Runs in CI on a clean Ubuntu runner. |
| Policy gate | Strict versioned YAML; explicit routing for all four verdicts; fail-closed validation/evaluation; labels; non-accusatory follow-up messages; CLI validate/evaluate; action label/comment routing including bundle-less `needs_information`. |
| Local history | SQLite (`modernc.org/sqlite`, no cgo) metadata store; repo/report-fingerprint/verdict/date/limit filters; show; row-only prune; configurable `history_path`/`retention_days`; `--no-history`; failures warn without losing the bundle. |
| Tests | Unit/CLI integration tests with an injected fake runner, opt-in live Docker tests, policy/history tests, Ed25519 and hybrid sign/verify/tamper/cross-scheme tests, shipped-example verification, live GitHub Action/policy demos and GitHub Actions `Go checks` + `Docker live checks`. Race/vet/gofmt checks pass locally (see below). |

Intentionally not supported in the FR-02 subset: devcontainer features, lifecycle commands, mounts/runArgs/container overrides, build args, Compose runtime settings (ports/volumes/env/secrets/privileged) and multi-file Compose overrides. Implicit image pulls are still never performed.

Agent-assisted completion is deliberately narrow: no built-in provider/model/key, no streaming or arbitrary tool APIs, no host-file access, no network override for agent-run commands, and no automatic application of a recipe outside normal reviewable verification. The core verification path makes no model call.

Kata/Firecracker can only be used through an operator-registered Docker runtime via `isolation: other` + `container_runtime`; ProofGate does not install/configure backends, implement direct Firecracker/Kubernetes execution, detect rootless mode by socket ownership or attest runtime identity.

Redaction is best effort, not a guarantee: unknown or encoded secret formats can still survive in logs, errors, bundles or model outputs.

Key rotation/revocation is local trust-list verification; the trust/revocation lists are operator-supplied and are not embedded in bundles or propagated automatically.

Not yet implemented: cosign/Sigstore signing, HSM storage, timestamping/transparency logs, hosted multi-tenant service or platform API, policy-driven issue state changes beyond labels/comments. Nothing in this slice generates exploits or tests live systems.

## Quickstart

Prerequisites: Go 1.27.5 or newer, git, a running Docker daemon and the `docker` CLI. A prebuilt image must already exist locally unless `--pull` is passed; ProofGate never pulls implicitly and can build from an operator-supplied Dockerfile, Compose service or strict devcontainer.json subset with build network disabled by default.

```sh
go build -o bin/proofgate ./cmd/proofgate
go test ./...
go vet ./...

bin/proofgate verify --help
bin/proofgate keygen
bin/proofgate keygen --scheme hybrid
bin/proofgate bundle verify --bundle examples/evidence-bundle.example.json
```

The [quickstart guide](docs/quickstart.md) starts with `./examples/demo/run-demo.sh` and then walks through each step manually: a synthetic local repository, a signed verification, the generated bundle and verification with the public key. The Docker execution path and automated demo are live-tested in CI; local Docker is not available on the current Windows 1909 host.

## Commands and exit codes

```text
proofgate verify --report FILE [--repo DIR] [--image REF] [--pull] [--use-report-image]
                [--dockerfile FILE] [--build-context DIR]
                [--compose-file FILE] [--compose-service NAME]
                [--devcontainer PATH] [--allow-build-network]
                [--isolation docker|docker_rootless|gvisor|other]
                [--container-runtime NAME]
                [--assist --assist-policy FILE --assist-endpoint URL
                 --assist-model NAME --assist-key-file FILE [--assist-log FILE]]
                [--runs N] [--out DIR] [--config FILE] [--sign-key FILE]
proofgate patch-check ...          # same flags; subject.head_commit required
proofgate bundle verify --bundle FILE [--public-key FILE ...] [--allow-missing-artifacts]
                         [--revoked-key-id HEX ...] [--revoked-keys-file FILE]
proofgate policy validate|evaluate ...
proofgate history [list|show|prune] ...
proofgate keygen [--out DIR] [--scheme ed25519|hybrid]
proofgate version
```

| Exit code | Meaning |
|---:|---|
| 0 | `reproduced` (or a non-verification command succeeded) |
| 1 | usage, configuration, I/O, signing, Docker or other operational error |
| 2 | `not_reproduced` |
| 3 | `needs_information` — incomplete/malformed report, recipe, image/build definition, commit, or assistant stop/no recipe; no bundle written |
| 4 | `inconclusive` — timeout, error or conflicting vulnerable-phase runs |

`patch-check` follows the verdict exit code; a failed patch check is recorded in `bundle.json` (`patch_check.passed: false`) and the Markdown summary. `verify` with a bad signature key or an unreachable Docker daemon exits `1`.

## Security and honest verdicts

- **No host execution:** report-controlled commands run only through the Docker runner. There is no host-shell fallback. Docker is not a hard security boundary against a targeted kernel/container escape; see the [threat model](docs/threat-model.md).
- **No network by default:** verification containers run with `--network=none`; images are never pulled automatically (only an explicit `--pull` of a digest-pinned reference uses the registry); Dockerfile `RUN` steps use `--network=none` unless `--allow-build-network` is explicitly passed; there is no telemetry or external API call.
- **Build definitions are operator input:** Dockerfile, build-context, Compose and devcontainer paths come only from CLI flags/config—never from untrusted report content. Build `RUN` steps execute on the Docker builder, not inside the hardened verification container; review build definitions and build contexts before use.
- **No host secrets:** only fixed container environment variables are set; no host env pass-through, Docker socket, or credential mounts.
- **Optional assistant is opt-in and BYO-key:** only the explicit `--assist` flag plus a strict source/repository allowlist policy enables it. The API key comes from an operator file, is never logged/bundled/passed to the sandbox, and is sent only to the operator-supplied HTTPS (or loopback) endpoint with redirects and environment proxies disabled. Report text and redacted sandbox output are sent to that endpoint only when opted in; every proposed command still runs only inside the network-disabled Docker sandbox and all actions are logged.
- **`not_reproduced` is not “false”:** the verdict and every bundle state the scope and limitations. ProofGate does not auto-close reports or accuse reporters.
- **Exit codes are the signal in this slice:** the recipe's expected before/after exit codes define the claimed vulnerable signal. The tool does not scrape output for exploit proof. A patch is marked passed only when all before runs show the signal and all after runs are clean.
- **Signing is optional:** unsigned bundles are valid but have no authenticity. A `bundle_id` is a content identifier, not a signature. Verify signed bundles with a trusted public key whose scheme matches the bundle (`ed25519` or hybrid `ed25519+ml-dsa-65`; both hybrid components are required). Redaction is best effort; never give live secrets to untrusted code, and treat bundles/logs as sensitive.
- **Preflight incomplete input does not produce a bundle:** the schema requires a complete subject and recipe, and inventing a run would be misleading. A missing recipe is rejected unless explicit `--assist` is used and the operator's allowlist policy, endpoint and key are supplied; if the assistant stops or fails to produce a valid recipe, the result is `needs_information` with no bundle (the action log is still written). Once runs are attempted, every verdict (including `inconclusive`) is bundled.

## Repository layout

| Path | Contents |
|---|---|
| [`cmd/proofgate`](cmd/proofgate/main.go) | CLI entry point. |
| [`internal/`](internal/) | Go packages for config, ingest, recipe, workspace, sandbox, verifier, evidence, policy, history, image pinning, image build, optional assistant, model, version and CLI. Architecture: [docs/architecture.md](docs/architecture.md). |
| [`schemas/`](schemas/evidence-bundle.schema.json) | Evidence-bundle JSON Schema `0.1.0` and its embedded Go package. |
| [`examples/`](examples/README.md) | Synthetic report fixtures, sealed example bundle, Markdown and logs, plus `policy.yml` and `assist-policy.yml` examples. |
| [`examples/demo/`](examples/demo/README.md) | Deliberately vulnerable synthetic checkout project and automated quickstart demo. |
| [`action.yml`](action.yml) | Composite GitHub Action (PG-107); usage in [docs/github-action.md](docs/github-action.md). |
| [`docs/`](docs/) | Architecture, threat model, quickstart, signatures and key formats, GitHub Action, policy, history and decision records. |
| [`validation/`](validation/README.md) | Preparation-only Phase 0 drafts: interview guide, report-labelling protocol/template, landing-page copy, schema-review guide. No validation gate items are claimed complete. |
| [`tools/genexample`](tools/genexample/main.go) | Maintenance tool that regenerates the shipped example bundle. |
| [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | CI: Go checks plus live Docker sandbox, CLI and quickstart-demo checks. |
| [`.github/workflows/proofgate-demo.yml`](.github/workflows/proofgate-demo.yml) | Runnable label/manual-dispatch caller of the root action; tested via issue #1. |
| [`.github/workflows/proofgate-policy-demo.yml`](.github/workflows/proofgate-policy-demo.yml) | Label/manual-dispatch policy-routing demo; tested on issues #1 and #2. |
| [`ROADMAP.md`](ROADMAP.md) | Validation plan, ticket acceptance criteria and current [implementation status](ROADMAP.md#implementation-status). |

## Read next

1. [docs/quickstart.md](docs/quickstart.md) — run the automated demo and the synthetic flow.
2. [docs/signatures.md](docs/signatures.md) — Ed25519 and hybrid Ed25519 + ML-DSA-65 schemes, key formats, key IDs and limits.
3. [docs/github-action.md](docs/github-action.md) — label/manual-dispatch action usage, inputs, outputs and live evidence.
4. [docs/policy.md](docs/policy.md) — routing model, fail-closed YAML, follow-up wording and live evidence.
5. [docs/history.md](docs/history.md) — SQLite history queries, privacy, retention and filters.
6. [docs/architecture.md](docs/architecture.md) — components, verdict rules, bundle identity, signing, image sources and optional assistant.
7. [docs/threat-model.md](docs/threat-model.md) — trust boundaries, controls and residual risk.
8. [SPEC.md](SPEC.md) — product scope and requirements.
9. [ROADMAP.md](ROADMAP.md) — validation plan, tickets and what remains.
10. [examples/reports/README.md](examples/reports/README.md) — accepted report encodings.
11. [AGENTS.md](AGENTS.md) — instructions for coding/research agents.
12. [schemas/evidence-bundle.schema.json](schemas/evidence-bundle.schema.json) and [examples/evidence-bundle.example.json](examples/evidence-bundle.example.json).

## Validation gate (still open)

The original gate in [ROADMAP.md](ROADMAP.md#phase-0--validation-weeks-02) remains: 15+ interviews (10 maintainers, 3 VDP/bug-bounty, 2 AppSec), 20 labelled real AI-generated reports, 3 maintainer pilot commitments, and 2 paid-buyer signals. None is claimed as complete here. Preparation-only drafts (interview guide, report-labelling protocol/template, landing-page copy, schema-review guide) are in [`validation/`](validation/README.md); they do not substitute for real consented interviews, reports, sign-ups, reviews, pilots or paid signals. The owner's 2026-12-15 instruction to start development is recorded in [ADR 0001](docs/decisions/0001-owner-override-phase-0.md); the kill/pivot criteria still apply if validation later fails. Public launch, hosted services, pricing and license selection remain deferred.
