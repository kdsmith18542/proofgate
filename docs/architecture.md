# ProofGate architecture

**Status:** early Go MVP slice (PG-101–PG-110, PG-202, PG-203, PG-401, PG-402) · **Updated:** 2026-12-16

ProofGate turns an untrusted vulnerability report into a normalized claim and
recipe, executes the recipe in an isolated Docker container against a base
commit (and an optional patched commit), applies deterministic verdict rules,
and writes a signed-or-signable evidence bundle plus a Markdown summary.

The core path has **no language model, no telemetry, no network client and no
host execution of the reproducer**.

## Package map

| Package | Responsibility |
|---|---|
| `cmd/proofgate` | CLI entry point; signal-aware context; no business logic. |
| `internal/cli` | Commands, flags, output, exit codes, key handling, orchestration. |
| `internal/config` | Strict YAML runtime configuration over safe defaults. |
| `internal/ingest` | JSON, Markdown, exported GitHub issue and exported GitHub advisory report adapters. No URL fetching. |
| `internal/recipe` | Recipe input normalization, defaults and validation. |
| `internal/workspace` | Resolve a commit and export it with `git archive` into a safe temporary snapshot. |
| `internal/sandbox` | Hardened Docker CLI runner, fixed container environment, limits, bounded logs, cleanup. |
| `internal/verifier` | Pure, deterministic exit-code classification, verdict rules, patch-check rules and mandatory limitations. |
| `internal/evidence` | Bundle construction, redaction, artifacts, canonicalization, bundle ID, Ed25519 and hybrid Ed25519 + ML-DSA-65 signing/verification, key parsing, JSON Schema validation, Markdown rendering, safe writes. |
| `internal/policy` | Strict versioned policy YAML, fail-closed verdict routing, labels and non-accusatory follow-up messages. |
| `internal/history` | Local SQLite verification metadata store, filtered queries and row-only retention. |
| `internal/model` | Shared domain types that mirror evidence-bundle schema 0.1.0. |
| `internal/imagepin` | Digest-pinned image reference validation. |
| `internal/imagebuild` | Operator-supplied sandbox image sources: prebuilt/pull planning, Dockerfile, strict Compose service and devcontainer.json subset parsing, Docker CLI build/pull execution with bounded logs. |
| `internal/assist` | Optional FR-09 completion: strict allowlist policy, OpenAI-compatible chat-completions client (BYO key, bounded/no redirects/no proxy), JSON action loop over the existing sandbox runner, bounded redacted action log. Imported only by the explicit CLI opt-in path. |
| `internal/redact` | Shared best-effort secret redactor (`Log`, `String`) for evidence/assistant logs and sandbox, imagebuild and assistant error details; ordered, idempotent patterns for PEM keys, URL userinfo, webhooks and common token/JWT/sensitive-assignment formats. |
| `internal/version` | Build identity for `--version` and `generator`. |
| `schemas` | Embeds `evidence-bundle.schema.json` so validation is offline. |
| `examples/reports` | Synthetic report fixtures for all ingestion adapters. |
| `examples/evidence-bundle.example.*` | A schema-valid, sealed example bundle and its Markdown summary. |

## Verification flow

```text
report file ─▶ ingest.ParseFileWithOptions ─▶ normalized claim + subject + recipe?
                                          │
               config + CLI flags ────────┤
                                          ▼
                  recipe missing and --assist?
                    │ no  ─▶ recipe.Normalize / Validate
                    │ yes ─▶ policy allowlist + BYO endpoint/key
                    │        ─▶ DockerRunner.Check + snapshots + imagebuild.Resolve
                    │        ─▶ assist.Complete: model JSON actions
                    │             run ─▶ hardened DockerRunner.Run (network=none)
                    │             recipe ─▶ validate ─┐
                    │             stop/no recipe ─▶ needs_information (no bundle; log written)
                    ▼                                 │
                    recipe.Normalize / Validate ◀─────┘
                                          │
                            imagebuild.PlanSource ─▶ validated source plan
                                          │
                            DockerRunner.Check (daemon reachable)
                                          │
                   isolation profile ─▶ runtime/rootless preflight, fail closed
                                          │
              workspace.Prepare(base_commit) ── git archive ─▶ read-only snapshot
              workspace.Prepare(head_commit) ── git archive ─▶ read-only snapshot (if patched)
                                          │
                            imagebuild.Resolve ─▶ local digest/ID (explicit pull/build if requested)
                                          │
                  before phase: runs_per_phase × DockerRunner.Run
                  after phase:  runs_per_phase × DockerRunner.Run (if patch present)
                                          │
                            verifier.Evaluate ─▶ verdict + patch_check + limitations
                                          │
                       evidence.Build ─▶ evidence.Seal ─▶ optional evidence.Sign
                                          │
                         Built.Write(outDir) ─▶ logs/, bundle.md, bundle.json
```

The assistant branch only runs when the report omits its recipe and the
operator supplied explicit `--assist` plus valid policy/endpoint/model/key
arguments. Reports with an existing recipe are verified normally without any
model call. The flow above depicts shared preparation ordering; in practice
image planning happens before Docker/snapshot work, and assistant completion
runs after the base snapshot and resolved image are ready.

Preflight failures that mean the report cannot be verified (missing image,
malformed/unsupported image build definition, invalid recipe, unknown commit,
missing patch for `patch-check`, assistant stop or failure to produce a valid
recipe within `max_steps`) exit with code `3` (`needs_information`) and
do **not** write a bundle: the schema requires a complete subject/recipe, and
inventing a run would be misleading. Missing/unreadable build files or a failed
pull/build are operational errors (exit `1`) and also produce no bundle. Once
runs have been attempted, a bundle is written for every verdict, including
`inconclusive`. Runner failures during a run are recorded as `error` runs; they
are never silently skipped.

## Reports and recipes

Report formats and examples are documented in
[examples/reports/README.md](../examples/reports/README.md). In short:

- Normalized JSON/YAML-shaped JSON: `claim`, `subject`, `recipe`.
- Markdown: an H1 plus exactly one fenced `proofgate` metadata block (YAML or
  JSON) containing `claim`, `subject`, `recipe`.
- Exported GitHub issue or advisory payload: metadata is read from a
  `proofgate` block in the body/description; source, summary, URL and repo fall
  back to payload fields. Exported payload files are read locally; ProofGate
  never calls GitHub.

Report parsing is strict and bounded: 4 MiB maximum, valid UTF-8, no NUL,
duplicate JSON keys and unknown metadata fields rejected. The report's raw
bytes are hashed into `claim.report_sha256`. A recipe is required by default;
`ingest.ParseFileWithOptions(..., AllowMissingRecipe: true)` is used only by
the explicit `--assist` CLI path, and still validates claim/subject and any
present recipe. `Report.RawText` keeps the raw bytes for that opted-in assistant
prompt (truncated and redacted before sending).

A normalized recipe has:

- `type`: `shell`, `go_test` or `command`. All recipes are executed as an argv
  array inside the container; ProofGate never runs the argv through a host
  shell. For a shell script use e.g. `["sh", "./repro/run.sh"]`; to use shell
  syntax use `["sh", "-c", "..."]`.
- `command`: non-empty array of non-empty arguments, no NULs. `go_test` defaults
  to `["go", "test", "./..."]` when omitted.
- `runs_per_phase`: default 3, range 1–50. Precedence is `--runs` > explicit
  report value > `config.runs_per_phase`.
- `working_dir`: default `/workspace`; must be a clean absolute POSIX path.
- `expected_before_exit_code` (default 1) and `expected_after_exit_code`
  (default 0): must differ; each 0–255. For this slice the expected exit code
  **is** the claimed vulnerable signal.

## Sandbox image preparation (FR-02)

Image sources are operator-supplied; report files cannot name host build paths
or trigger builds. `internal/imagebuild.PlanSource` validates the source
without invoking Docker and returns a plan:

- **Prebuilt**: `--image` must be digest-pinned (`repo@sha256:<64 hex>` or a
  local `sha256:<64 hex>` image ID). No pull is attempted unless `--pull` is
  passed explicitly. The report is untrusted, so its `subject.base_image` is
  ignored unless the operator passes `--use-report-image`; that image must
  already exist locally, is never pulled, and the bundle records a limitation
  saying the report chose the sandbox image.
- **Explicit pull**: `--pull` requires `--image repo@sha256:<64 hex>` and runs
  `docker pull <pinned>`. The pull output is bounded and stored as a redacted
  `logs/build.log` artifact; the requested digest is recorded.
- **Dockerfile**: `--dockerfile FILE` with optional `--build-context DIR`
  (default: the Dockerfile's directory).
- **Compose**: `--compose-file FILE` plus optional `--compose-service NAME`
  (required when the file defines multiple services). Only the selected
  service's `image` (must be digest-pinned) or `build` mapping is used. Runtime
  Compose settings such as volumes, ports, environment, privileged mode and
  secrets are ignored because ProofGate runs its own hardened container. Inside
  `build`, only `context`, `dockerfile` and `target` are accepted; `args`,
  `secrets`, `ssh`, `network`, `privileged`, `cache_from`, `additional_contexts`
  and other keys fail closed.
- **Devcontainer**: `--devcontainer PATH` accepts a `devcontainer.json` file or
  a directory containing `devcontainer.json` or
  `.devcontainer/devcontainer.json`. JSONC comments and trailing commas are
  accepted. The supported strict subset is `name`, `image` (digest-pinned),
  `build {dockerfile, context, target}` or a single `dockerComposeFile` string
  plus `service`. Other fields (features, mounts, runArgs, lifecycle commands,
  build args/cacheFrom, environment/user overrides) fail closed.

Built images run through `docker build` as argv with `--file`, `--iidfile`,
`--pull=false`, `--label=proofgate.managed=true`, `--network=none` unless
`--allow-build-network` is explicitly supplied, optional `--target`, and the
absolute build context. No `--build-arg`, `--secret`, `--ssh` or entitlement
flags are passed. The local image ID from the `--iidfile` is validated as
`sha256:<64 hex>` and used for verification; `subject.base_image_digest`
records that ID (or the pinned digest for prebuilt/pulled images). Build/pull
output is capped by `log_limit_bytes`, redacted, truncated with the standard
marker if needed, and stored as `logs/build.log`. Builds have a separate
`build_timeout_seconds` limit (default 600). This runs `RUN` instructions on
the Docker builder: treat the build definition and context as trusted operator
input; see [threat-model.md](threat-model.md).

Malformed, ambiguous or unsupported build definitions wrap
`imagebuild.ErrInvalidSource` and map to `needs_information` (exit `3`);
missing/unreadable paths and pull/build failures are operational errors (exit
`1`). Neither writes a bundle.

## Optional agent-assisted completion (FR-09/PG-401)

The core path is model-free. `proofgate verify|patch-check --assist` is an
explicit, off-by-default path for a report that omits its recipe:

- **Policy allowlist**: `--assist-policy FILE` is strict YAML (`version: 1`,
  `enabled: true`, non-empty exact `allow_report_sources` and
  `allow_repositories`, optional `max_steps` 1–10 default 4 and
  `request_timeout_seconds` 1–300 default 30). Unknown fields, disabled
  policies, empty/duplicate lists and out-of-range values fail closed. The
  report's normalized source and exact `subject.repo` must both match before
  Docker or model use. See [examples/assist-policy.yml](../examples/assist-policy.yml).
- **BYO model endpoint and key**: `--assist-endpoint URL`, `--assist-model
  NAME` and `--assist-key-file FILE` are required when completion is needed.
  The endpoint is an OpenAI-compatible chat-completions URL; it must be
  `https`, or `http` only for a loopback host (for local mocks/proxies).
  Embedded credentials, fragments, redirects and environment proxies are
  refused. The key is read from the file, sent only as an Authorization bearer
  header, scrubbed from returned content/errors and never logged, bundled or
  given to the sandbox. Request/response bodies, content size and timeout are
  bounded.
- **Sandbox-only JSON actions**: `internal/assist` sends the report metadata,
  a bounded/redacted report excerpt and, on later turns, redacted command
  output to the endpoint, explicitly labelled untrusted data. Each model turn
  must return one strict JSON object: `run` (argv command), `recipe` (validated
  by `internal/recipe`) or `stop`. Invalid JSON/actions/recipes are logged and
  returned to the model for correction until `max_steps` is exhausted. A `run`
  executes only through `sandbox.Runner` with the same hardened flags and
  limits as verification, including `--network=none`; there is no host
  execution, no host-file access and no network override for agent commands.
- **Logging and verdict**: model request metadata, responses, actions, sandbox
  commands/results/outputs and final status are redacted best effort and kept
  in a bounded action log. It is written as a mode-0600 standalone file
  (`--assist-log FILE`, or default `<--out or config.output_dir>/assist.log`)
  including on stop/API failure, and stored as `logs/assist.log` in the bundle
  when verification proceeds. Once a recipe is proposed it is validated and
  run through the normal deterministic verification/patch-check pipeline; the
  bundle records a limitation that an assistant was used. Assistant stop or
  exhaustion without a valid recipe returns `needs_information` (exit 3) with
  no bundle; model/transport failure returns exit 1. Reports that already have
  a recipe skip the assistant entirely.

## Sandbox execution

`internal/sandbox` runs the operator's Docker CLI directly as argv; it does not
use a host shell or the Docker Go SDK, and it has no host-execution fallback.

The runner supports strict isolation profiles selected by config `isolation`
(default `docker`) or CLI `--isolation`, plus config `container_runtime` / CLI
`--container-runtime NAME` where applicable:

- **`docker`** uses the daemon default runtime (no explicit `--runtime` flag)
  and records `environment.isolation: "docker"`. `container_runtime` is
  rejected.
- **`docker_rootless`** requires the daemon to report rootless mode: before
  snapshots, image work, assistant calls or any run, the CLI calls
  `DockerRunner.CheckRootless`, which queries
  `docker info --format '{{json .SecurityOptions}}'` and requires an entry
  `name=rootless`. It adds no `--runtime` flag, rejects `container_runtime`,
  records `environment.isolation: "docker_rootless"`, and adds a rootless
  defense-in-depth limitation. Missing/malformed data, a rootful daemon,
  daemon errors or a runner that cannot verify fail with exit 1 and no bundle,
  with no fallback.
- **`gvisor`** maps to the fixed Docker runtime `runsc`; `container_runtime`
  is rejected. Before snapshots/image work/assistant calls/runs,
  `DockerRunner.CheckRuntime` queries
  `docker info --format '{{json .Runtimes}}'` and requires `runsc` to be
  listed. Missing/malformed runtime data, daemon errors or a runner that cannot
  verify fail operationally (exit 1, no bundle) with no fallback. Every
  verification and assistant-run sandbox container receives `--runtime=runsc`;
  the bundle records `environment.isolation: "gvisor"` plus a defense-in-depth
  limitation.
- **`other`** requires non-empty `container_runtime` (validated safe runtime
  name such as `kata-runtime`) and runs the same daemon runtime preflight; the
  runtime is passed as `--runtime=<name>` to verification and assistant
  containers. The bundle records `environment.isolation: "other"` and a
  limitation naming the runtime and stating that its implementation,
  configuration and isolation guarantees were not attested.

All profile preflights happen before snapshots, image building/resolution,
assistant calls or any run, so failures write no bundle and never silently fall
back. Explicit image builds still run on the Docker builder, not under the
verification runtime. Kata/Firecracker can be used only through an
operator-registered Docker runtime; direct Firecracker/Kubernetes execution,
backend installation/configuration, rootless detection by socket ownership and
runtime attestation are not implemented in this slice; see
[ADR 0005](decisions/0005-stronger-isolation-profiles.md) and
[ADR 0006](decisions/0006-rootless-and-custom-runtime-isolation.md).

For every run the container gets:

- a digest-pinned image reference (pinned repo digest or built local image ID),
  `--pull=never` (no implicit pull);
- the selected isolation runtime (`--runtime=runsc` for `gvisor`,
  `--runtime=<container_runtime>` for `other`; absent for `docker` and
  `docker_rootless`);
- `--network=none`, `--read-only`, non-root numeric user `65534:65534`,
  `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--pids-limit`,
  memory and swap limits, and a CPU quota;
- a bind mount of the commit snapshot at `/workspace`, read-only, plus a
  writable `/tmp` tmpfs sized by `tmpfs_mb` for Go caches and temporary files;
- only fixed environment variables (`HOME`, `GOCACHE`, `GOTMPDIR`, `TMPDIR`,
  `XDG_CACHE_HOME` under `/tmp`) — no host environment pass-through, no
  `--env-file`, no Docker socket, no SSH agent or cloud credentials;
- an explicit entrypoint override, unique container name, `--rm`, log driver
  `none`, a per-run wall-clock timeout, and bounded combined stdout/stderr.

On timeout/cancel/failure the runner kills the client and issues an explicit
`docker rm -f` with a fresh short context; cleanup failure is surfaced. Docker
CLI exit code 125 (daemon/image/CLI failure) is treated as a runner error, not
a recipe exit code. See [threat-model.md](threat-model.md) for assumptions and
residual risk; Docker is not a hard boundary for a targeted kernel exploit.

Snapshots are made with `git rev-parse` + `git archive` from the local repo,
without touching the user's working tree. The custom extractor rejects unsafe
tar paths, symlinks/hardlinks and excessive files/bytes. Snapshot files are
made readable by the container's non-root UID (world-readable within a random
temporary path that is removed after the run).

## Verdict rules

The exit code is interpreted per phase against the recipe's two expected codes:

| Phase | Exit equals expected before code | Exit equals expected after code | Any other exit |
|---|---|---|---|
| `before` | `vulnerable_signal` | `no_vulnerable_signal` | `error` |
| `after` | `vulnerable_signal` | `no_vulnerable_signal` | `error` |

A timeout is always `timeout`. A run that cannot start because of a runner
failure is recorded as `error`. A Docker exit code matching neither
expectation is an `error` outcome.

`verifier.Evaluate` applies these rules in order:

1. **`needs_information`** — no before runs, the number of runs does not equal
   `runs_per_phase`, or a patch was requested without the required number of
   after runs. Nothing is inferred or skipped.
2. **`inconclusive`** — any before run is `timeout`, `error` or unknown, or
   before runs conflict (`vulnerable_signal` and `no_vulnerable_signal` both
   observed). A mixture is never rounded up to reproduced.
3. **`reproduced`** — every before run is `vulnerable_signal`. If a patch was
   requested, `patch_check` is present: it passes only if every after run is
   `no_vulnerable_signal` with consistent phase labels. If the patch does not
   change the outcome, the verdict stays `reproduced` and
   `patch_check.passed` is **false**; a patch is never marked passed unless the
   vulnerable behavior was reproduced before and absent after.
4. **`not_reproduced`** — every before run is `no_vulnerable_signal`. If a
   patch was requested, `patch_check` is evaluated and **never passed**,
   because no reproduced behavior existed for the patch to remove.

`not_reproduced` means “not observed under these conditions,” not “false.”
Every bundle carries mandatory limitations; not_reproduced bundles state this
explicitly. No auto-close, public accusation or reporter scoring exists.

`patch-check` is the same engine but requires `subject.head_commit`; the exit
code still follows the verdict. A failed patch check is reported in
`bundle.json` (`patch_check.passed: false`) and in the Markdown summary rather
than as a separate exit code.

## Evidence bundle and signing

The contract is [evidence-bundle.schema.json](../schemas/evidence-bundle.schema.json)
version 0.1.0; [the example](../examples/evidence-bundle.example.json) is a
sealed bundle that passes the embedded schema and bundle-ID verification.

- `bundle_id` is SHA-256 over canonical JSON of the bundle with exactly
  `bundle_id`, `signature`, `created_at`, and each run's `duration_ms` and
  `started_at` removed. Everything else is covered, including outcomes, exit
  codes, log hashes/excerpts, artifacts, limitations, environment, recipe and
  patch check. Reruns with the same inputs and same observed outcomes/logs get
  the same ID despite different wall-clock times and durations.
- Canonical JSON sorts object keys, uses no insignificant whitespace, preserves
  integer tokens, and disables HTML escaping. Go's escaping of U+2028/U+2029 is
  the one documented difference from strict RFC 8785; it is stable across
  sign/verify.
- A signature covers the canonical full bundle with only `signature` omitted.
  It therefore binds `bundle_id`, timestamps and run durations too. Two schemes
  are implemented (see [signatures.md](signatures.md) for the full contract):
  - `ed25519` (default): 64-byte Ed25519 signature over the canonical payload.
    `key_id` is SHA-256 of the raw 32-byte Ed25519 public key.
  - `ed25519+ml-dsa-65` (hybrid AND composition): signature bytes are the
    64-byte Ed25519 signature followed by the 3309-byte ML-DSA-65 signature
    (3373 bytes total), both over the domain-separated message
    `proofgate:signature:ed25519+ml-dsa-65:v1:` plus the canonical payload.
    Both components must verify; there is no single-component fallback.
    `key_id` is SHA-256 of a separate domain prefix followed by the raw
    Ed25519 and packed ML-DSA-65 public keys.
- The scheme must match the verification key's scheme; candidate keys are
  never tried speculatively and malformed or reordered hybrid key files are
  rejected. `key_id` and `signed_at` are signature-block metadata; `key_id` is
  checked against the supplied key, `scheme` is checked against the key, and
  `signed_at` is not covered by the signature.
- A bundle ID is a content identifier, **not** an authenticity proof: anyone
  can edit an unsigned bundle and recompute it. Authenticity requires a
  signature verified with a trusted public key.
- `bundle verify` validates the raw JSON against the embedded schema with
  format assertions, strict decoding (unknown fields, duplicate keys, trailing
  data and non-schema spellings rejected), recomputes `bundle_id`, and when
  `--public-key` is given requires and verifies the signature with the matching
  scheme. `--public-key` is repeatable for local key rotation (all keys are
  validated; key_id/scheme selection is fail-closed and never cross-scheme);
  repeatable `--revoked-key-id` or `--revoked-keys-file` rejects bundles whose
  signature key_id or verifying key ID is revoked (including key_id-less
  signatures). Revocation flags require a public key; trust/revocation lists
  are operator-supplied and not embedded in bundles. Without a key it reports
  signed content as **signature NOT verified**. See [ADR 0008](decisions/0008-signing-key-rotation-and-revocation.md).

`evidence.Build` writes one bounded log artifact per run (`logs/before-1.log`,
`logs/after-1.log`, …), an optional `logs/build.log` when an explicit pull or
build ran and an optional `logs/assist.log` when explicit assistant completion
ran, redacts recognised secrets via `internal/redact` before hashing/storing,
records `log_sha256` and a bounded `log_excerpt` for runs, and marks
redacted/truncated artifacts. The same shared redactor sanitizes sandbox/image
build/assistant error tails and assistant HTTP error details so recognised
secrets are replaced with `[REDACTED]` before reaching stderr or CI logs;
redaction remains best effort (see [threat-model.md](threat-model.md)). Redaction is best effort, not a guarantee — see the threat model.
`Built.Write` validates schema and ID, rejects unsafe output paths, writes logs
and `bundle.md`, and writes `bundle.json` last as the commit point.

## CLI and exit codes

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
proofgate patch-check ...          # same flags, subject.head_commit required
proofgate bundle verify --bundle FILE [--public-key FILE ...]
                         [--revoked-key-id HEX ...] [--revoked-keys-file FILE]
proofgate policy validate|evaluate ...
proofgate history [list|show|prune] ...
proofgate keygen [--out DIR] [--scheme ed25519|hybrid]
proofgate version
```

`verify` and `patch-check` also accept `--no-history`. `policy` and `history`
commands use exit 0 for a valid query/validation and exit 1 for usage, invalid
policy/bundle or database errors; they do not change the verification exit
codes above.

| Exit code | Meaning |
|---:|---|
| 0 | `reproduced` (or a non-verification command succeeded) |
| 1 | usage, configuration, I/O, signing, Docker or other operational error |
| 2 | `not_reproduced` |
| 3 | `needs_information` — incomplete/malformed report, recipe, image/build definition, commit, or assistant stop/no recipe; no bundle |
| 4 | `inconclusive` — timeout, error or conflicting vulnerable-phase runs |

Default output is `<output_dir>/<bundle_id>/` (default
`.proofgate/runs/<bundle_id>/`) with `bundle.json`, `bundle.md`, and `logs/`.
`--out DIR` selects an exact directory. `keygen` defaults to `.proofgate/keys/`
and refuses to overwrite existing keys; private keys are mode `0600`. The
default scheme writes `ed25519-private.pem`/`ed25519-public.pem`;
`--scheme hybrid` writes two-block `hybrid-private.pem`/`hybrid-public.pem`
files. Completed verifications are recorded in `.proofgate/history.db` unless
`--no-history` or `history_path: ""` is set; history stores metadata only.

Configuration is optional strict YAML (`proofgate.yml`/`proofgate.yaml` in the
working directory, or `--config`). Keys: `version`, `runs_per_phase`,
`timeout_seconds`, `memory_mb`, `cpu_millis`, `pids_limit`, `tmpfs_mb`,
`log_limit_bytes`, `log_excerpt_bytes`, `build_timeout_seconds`, `isolation`,
`container_runtime`, `output_dir`, `history_path`, `retention_days`. Unknown
keys and out-of-range values are rejected; `isolation` must be `docker`,
`docker_rootless`, `gvisor` or `other`, and `container_runtime` is required
only for `other`. Defaults: 3 runs, 120 s timeout, 512 MiB, 1 CPU, 128 PIDs,
64 MiB tmpfs, 1 MiB log capture, 4 KiB excerpt, 600 s image build/pull
timeout, `isolation: docker`, empty `container_runtime`,
`.proofgate/history.db`, 90-day row retention.

The tool makes no external calls other than the operator's local Docker CLI;
there is no telemetry.

## Scope of this slice and deferred work

Phase 1 P0 and the policy/history/signing P1/post-MVP FR-09 tickets are
implemented and tested: PG-101, PG-102, PG-103, PG-104, PG-105, PG-106, PG-107,
PG-108, PG-109, PG-110, PG-202, PG-203, PG-401 and PG-402. The Docker runner and
snapshot workspace are
unit-tested with an injected fake Docker CLI and live-tested by the GitHub
Actions **Docker live checks** job on Ubuntu (Docker 29.4.2, digest-pinned
`alpine`): isolation, network blocking, fixed environment, timeout cleanup,
signed patch verification, `not_reproduced` and `inconclusive` paths all
passed, and the same job runs the deliberately vulnerable quickstart demo.
CI run [`49880338557`](https://github.com/kdsmith18542/proofgate/actions/runs/49880338557)
also passed real Dockerfile, Compose and devcontainer image builds
(`TestLiveCLIImageBuild`) in that job. CI run
[`49893143807`](https://github.com/kdsmith18542/proofgate/actions/runs/49893143807)
passed both jobs with the mocked-endpoint assistant tests (no real provider
call).
The composite GitHub Action was exercised live by manual dispatch (artifact,
no comment by default) and by an issue-label trigger (artifact plus opt-in
comment); see [github-action.md](github-action.md). Policy routing was
exercised live for a reproduced issue (triage label) and a missing-evidence
issue (follow-up label + comment, no bundle); see [policy.md](policy.md).
Local SQLite history, metadata-only queries and row-only retention are
described in [history.md](history.md). Sandbox image sources (FR-02: prebuilt
digest, explicit pull, Dockerfile, strict Compose service and devcontainer.json
subset) are described above and in [ADR 0003](decisions/0003-sandbox-image-builds-and-pull.md).
The current Windows host cannot run Docker Desktop, so local live runs are
unavailable. Optional agent-assisted completion runs only through explicit
`--assist` + policy allowlist + BYO endpoint/key, with mocked-endpoint/fake-
sandbox tests and no real external provider call in CI. Devcontainer
features/lifecycle commands/mounts, Compose runtime semantics and multi-file
overrides, build args/secrets/SSH, implicit image pulls, built-in assistant
providers/model SDKs/streaming/tool APIs or network override for agent commands,
broader redaction hardening, cosign/Sigstore, direct Firecracker/Kubernetes
execution, backend configuration or runtime attestation for isolation, hosted
services and automatic recipe application are not in this slice.
gVisor/runsc, rootless Docker and custom daemon runtimes (e.g. Kata) are
implemented as opt-in profiles with fake-Docker tests; no live stronger-
isolation backend is installed in CI. See [ROADMAP.md](../ROADMAP.md) for
ticket status and acceptance criteria.
