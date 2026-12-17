# ProofGate threat model

**Status:** early development · **Applies to:** Go MVP slice (PG-101–PG-110, PG-202, PG-203, PG-401, PG-402) · **Updated:** 2026-12-16

ProofGate parses hostile reports and runs untrusted reproducers. This document
states what the current implementation does about that, what it explicitly
does not protect against, and what an operator still has to do.

## Assets and actors

| Asset | Why it matters |
|---|---|
| The developer/CI host and its credentials | A reproducer must never gain code execution on the host. |
| Source repositories | A report names a repository and commits; the snapshot is untrusted content. |
| Reports and logs | May contain false claims, prompt injection, canary secrets or malicious output. |
| Evidence bundles | Must stay faithful to what happened and be tamper-evident when signed. |
| Local history database | Metadata about prior verifications; local-only and privacy-sensitive because report fingerprints and repository names can reveal activity. |
| Signing private keys | Possession allows signing bundles with the same key identity. |
| Sandbox image sources | A built/pulled image determines everything the reproducer can access inside its container; build definitions and build contexts may read host files and execute code on the Docker builder. |
| Optional assistant credentials and data flow | The operator-supplied model API key file authenticates to the chosen endpoint; opted-in report text and redacted sandbox output are sent to that endpoint when `--assist` runs. |

The report author, the reproducer and model output are **untrusted**. The
operator's Docker daemon, the host kernel, the `git` binary, the Go toolchain,
operator-supplied build definitions/contexts, the Docker image and runtime the
operator chooses to run, and the operator-chosen model endpoint (as a data
processor) are **trusted**. A compromised daemon, kernel, toolchain, runtime,
build definition, image, model endpoint or key file is outside this model's
protection.

Report text is data. The core path has no language model: report text is parsed
structurally and is never interpreted as instructions to an agent. Only when
the operator explicitly enables `--assist` with a matching allowlist policy and
BYO endpoint/key is a bounded report excerpt and redacted sandbox output sent
as untrusted data to that endpoint; every model action is constrained to the
JSON protocol and runs only inside the hardened sandbox.

## Trust boundaries

```text
untrusted report file ──parse/strict validate──▶ normalized claim + recipe
                                                        │
operator flags/config ──imagebuild.PlanSource──▶ prebuilt digest | explicit pull |
                                                 trusted Dockerfile/Compose/devcontainer subset
                                                        │
trusted local git repo ──git archive + safe extract──▶ read-only snapshot
                                                        │
optional --assist + policy allowlist + BYO key ──▶ operator model endpoint
   ▲  (report excerpt + redacted output; untrusted JSON actions)  │
   └──────────────────────── action log ◀─────────────────────────┘
                              │ run/recipe actions only
operator's Docker daemon ──explicit pull/build────────▶ local digest/ID
                           ──isolation preflight───────▶ runtime/rootless must verify, else fail closed
                           ──hardened docker run──────▶ untrusted container
                                                        │
                                                       logs (capped, redacted)
                                                        ▼
                                              bundle.json / bundle.md
                                                │ optional Ed25519 or hybrid Ed25519 + ML-DSA-65
                                                ▼
                                              signed bundle
```

The only path that executes report-controlled or model-proposed commands is
`internal/sandbox`, through `docker run`. Nothing in ingestion, recipes, the
assistant action loop, verdict evaluation, evidence building or bundle
verification executes a command on the host or invokes a shell.

## Controls and threats

| Threat | Current control | Residual risk / limit |
|---|---|---|
| Host execution via report/reproducer | Recipes are argv arrays, never shell-interpolated on the host. The host runs only `git` read operations, `docker`, and ProofGate itself. The reproducer is passed after the image/entrypoint to `docker run`. No host fallback runner exists. Optional isolation profiles fail closed before snapshots/image work/assistant calls/runs: `gvisor` requires daemon runtime `runsc` and passes `--runtime=runsc`; `docker_rootless` requires `name=rootless` in daemon SecurityOptions with no `--runtime` flag; `other` requires a safe daemon-registered `container_runtime` (e.g. `kata-runtime`) and passes `--runtime=<name>`. Bundles record `environment.isolation` and profile-specific limitations; invalid combos/missing runtime/rootless data or unverifiable runners exit 1 with no bundle and no fallback. | A Docker/kernel/container-runtime escape or compromised Docker CLI/daemon/runtime could still reach the host. Default `docker`/runc is not a hostile-code boundary for a targeted kernel exploit; gVisor/rootless/custom runtimes are optional defense in depth, not certifications, and are not live-validated in CI. `other` verifies runtime registration only, not the underlying implementation/configuration. Image build `RUN` steps still use the Docker builder's runtime. |
| Command/argument injection into Docker flags | Image references must be digest-pinned and are validated by `internal/imagepin`; command arguments are separate argv elements; working directories must be clean absolute POSIX paths without traversal or control characters; snapshot paths are generated temp paths. | The Docker daemon still receives full control over its containers by design. A recipe can run any command allowed by the image. |
| Network exfiltration or fetching | Verification containers run with `--network=none` and `--pull=never`; no host environment is passed into the container and no Docker socket is mounted. Images are never pulled implicitly: `--pull` is an explicit operator action for a digest-pinned `repo@sha256:...` reference. Dockerfile builds pass `--network=none` to `docker build` by default; `--allow-build-network` is an explicit opt-in recorded in the CLI output and the build definition is operator-supplied. No `--build-arg`, `--secret`, `--ssh` or host-network entitlement is passed to the build. Agent-run commands use the same sandbox runner and cannot override the network mode. The optional assistant model call is the only external HTTP call in the tool: it happens only with explicit `--assist` plus policy/key, uses the operator-supplied endpoint (HTTPS, or HTTP only for loopback), ignores environment proxies and refuses redirects. | Docker may still resolve a missing `FROM` base image through the daemon/registry unless it is present locally; that base image is a trusted input. A preloaded network proxy/plugin at the daemon level is trusted. `--allow-build-network` weakens only the build step; verification containers and agent-run commands remain `--network=none`. The opted-in assistant HTTP request leaves the host to the operator's chosen endpoint; provider logging/retention is outside ProofGate. |
| Image build/pull definitions (FR-02) | Build sources and the sandbox image come only from operator CLI flags/config (`--image`, `--dockerfile`, `--build-context`, `--compose-file`, `--compose-service`, `--devcontainer`, `--pull`) — never from the untrusted report. The report's `subject.base_image` is ignored unless the operator passes `--use-report-image`; that image must already be local, is never pulled (`--pull` requires `--image` and cannot be combined with `--use-report-image`), and the bundle records a limitation saying the report chose it. Compose parsing extracts only the selected service's build `context`/`dockerfile`/`target` or digest-pinned `image`; runtime Compose settings and unsupported build keys fail closed. devcontainer.json is parsed as a strict JSONC subset (`name`, `image`, `build {dockerfile, context, target}`, single `dockerComposeFile` + `service`); features, mounts, runArgs, lifecycle commands and build args/cacheFrom fail closed. Build network is disabled by default, build output is bounded/redacted to `logs/build.log`, and the resolved local image ID or pinned digest is recorded in `subject.base_image_digest`. | `docker build` executes Dockerfile `RUN` instructions on the operator's Docker builder, not inside the verification container, and the build context can contain/read host files chosen by the operator. A malicious or careless Dockerfile/context is outside the sandbox boundary; review trusted build definitions, use a minimal context and never put secrets in it. `--allow-build-network` permits network access during build RUN steps. The recorded image ID is content identity, not provenance or a signature. |
| Secret exposure through container configuration | Container environment is fixed to `HOME`, `GOCACHE`, `GOTMPDIR`, `TMPDIR` and `XDG_CACHE_HOME` under `/tmp`; no `--env-file`, no host env pass-through, no Docker socket, no SSH/cloud credential mounts. Builds pass no build args, secrets or SSH forwarding. The assistant API key is read from an operator file, sent only in the model request Authorization header, scrubbed from returned content/errors, never logged or bundled, and never passed to Docker/the sandbox or set in its environment. | The checked-out snapshot, build context or built image may itself contain committed secrets. A reproducer can print anything readable in the image or snapshot. Build/pull output and assistant logs/responses may echo content; redaction is best effort and these files are sensitive bundle artifacts. The operator must protect the key file (for example mode `0600`) and endpoint. |
| Secrets in logs and bundles | Logs are bounded (`log_limit_bytes`, default 1 MiB) and passed through the shared `internal/redact` best-effort rules for PEM private keys, URL userinfo, Slack/Discord webhooks, Authorization/Bearer, GitHub/GitLab/Slack/Stripe/Google/npm/PyPI/SendGrid/JWT/AWS tokens, and common sensitive assignments; only a bounded excerpt is embedded in `runs[]`. Optional build/assistant logs (`logs/build.log`, `logs/assist.log`) are bounded/redacted; standalone `assist.log` is mode `0600` and redacted. Docker sandbox/daemon errors, image build/pull error tails and assistant HTTP error details also pass through the shared redactor. | Redaction is **best effort**, not a guarantee. Unknown secret formats, encoded/split values, mid-pattern truncations or arbitrary private source content can survive in logs, errors, bundles or model outputs. Opted-in prompts/responses and sandbox output may echo report/repository content to the operator's model endpoint. Do not run against repositories/commits containing live secrets, and treat bundles and logs as sensitive. |
| Malicious archive / path traversal | Snapshots come from `git archive` of a resolved commit and are extracted by a custom extractor that rejects absolute paths, `..`, symlinks/hardlinks and unsafe entries and enforces file/byte limits. Source working tree is not modified. | Git itself and `.gitattributes` export behaviour are trusted. Symlinks are currently rejected, so some repositories cannot be snapshotted yet. |
| Report parser exploitation / resource exhaustion | Report files are capped at 4 MiB; JSON/YAML parsing is strict about unknown metadata fields; no shell or eval; no network. YAML is only parsed from a single metadata block. | Parsing is in-process; a parser bug or very large nested structures within the size cap could still consume memory/CPU. |
| Untrusted command escaping sandbox limits | Per-run wall-clock timeout, memory/swap cap, CPU quota, PID limit, read-only root filesystem, dropped capabilities, `no-new-privileges`, non-root UID 65534, bounded tmpfs, bounded log capture and snapshot, max 50 runs per phase. | Docker resource limits depend on host cgroup configuration. A command can consume its allowed budget. Timeouts kill the client and issue an explicit `docker rm -f`; cleanup failure is surfaced as an error. |
| Fork bombs / disk filling | `--pids-limit`, memory cap, small `/tmp` tmpfs, read-only root, bounded snapshots and logs. The `/workspace` bind mount is read-only. | The image's own storage and Docker daemon state are outside this guarantee; no image-size limit is enforced. |
| Flaky, partial or misleading results | Runs are never retried silently; missing or extra runs produce `needs_information`; timeouts/errors/conflicts in the vulnerable phase produce `inconclusive`; a patch is marked passed only when all before runs show the signal and all after runs are clean. Mandatory limitations accompany every bundle. | Exit codes are the signal in this slice. A buggy recipe can produce misleading expected codes; results state scope only. |
| Report unfairly labelled “false” | `not_reproduced` is scoped wording and limitations explicitly say it does not mean the report is false. No auto-close, public accusation or reporter scoring exists. | Humans can still misuse the wording; docs and the Markdown summary repeat the limitation. |
| Evidence tampering | Bundles are sealed with a deterministic `bundle_id`; optional Ed25519 or hybrid Ed25519 + ML-DSA-65 signing covers canonical bundle content excluding the signature block (including artifact hashes such as `logs/build.log` and `logs/assist.log`); verification checks schema, bundle ID, scheme/key match, signature(s) and key ID, then hashes every artifact file beside `bundle.json` against its recorded SHA-256 and size (opened inside the bundle directory only; a missing file fails unless `--allow-missing-artifacts` is passed). Hybrid verification requires both components (AND) with no fallback. Key generation refuses to overwrite files. Rotation accepts multiple trusted public keys with fail-closed key-ID/scheme selection; revocation lists (`--revoked-key-id`/`--revoked-keys-file`) reject revoked signature key IDs or verifying key IDs, including key_id-less signatures. | Unsigned bundles have no authenticity; anyone can edit content and recompute `bundle_id`. A signed bundle is only as trustworthy as the public key's provenance. `key_id`/`signed_at` are signature-block metadata and are verified/bound only as described in [signatures](signatures.md) and [architecture](architecture.md). Trust/revocation lists are operator-supplied, not embedded or propagated; a verifier without the current revocation list will still accept a revoked key's valid old signature. A valid signature does not prove the claim or that the signer is trustworthy. |
| Future quantum or classical break of Ed25519 | Optional hybrid `ed25519+ml-dsa-65` scheme requires both Ed25519 and ML-DSA-65 signatures over a domain-separated payload; security holds while either component is unbroken, and key IDs are domain-separated. | Signing is optional and existing Ed25519-only bundles are not automatically upgraded; hybrid signatures are only as sound as the private keys and the pinned third-party `circl` implementation. This is algorithm agility, not a certification. |
| Policy routing and follow-up | Policy YAML is strict and fail-closed; unknown verdicts, fields, actions and missing rules refuse to route. Labels and follow-up comments are applied only after a valid bundle/verdict (or a known exit-3 preflight) and only when `policy` is explicitly supplied. Follow-up messages are operator-configured, factual and non-accusatory; no auto-close or state change beyond labels/comments exists. | The GitHub token can label/comment as the workflow permits; labels must exist; a poorly worded custom message is the operator's responsibility. Policy evaluation without a public key checks bundle schema/ID only, not signature authenticity; use `bundle verify --public-key` before trusting a signature. |
| Local history privacy | History stores only repo/commits/report SHA-256 fingerprint/bundle ID/verdict/patch flags/timestamps/bundle path; report text, logs, secrets and env are never passed to it. SQLite uses parameterized queries, local files, mode-0700 parent creation, row-only retention and `--no-history`. Tests cover canary/log exclusion. | Report fingerprints and local bundle paths are still sensitive metadata; the database is not encrypted. Anyone who can read the local file can see them. Do not share or commit the database; `.proofgate/` is gitignored. |
| Signing key exposure | Keys are generated locally under a default gitignored path; private key files (including both keys in a hybrid key file) are written `0600`; no key is logged or included in a bundle. Key parsers are strict about block types, order and count. | An operator can copy, commit or leak a key. A hybrid private key file contains both the Ed25519 and ML-DSA-65 private keys, so compromise of the file compromises the whole scheme. No HSM, rotation or revocation mechanism exists yet. |
| Agent-assisted completion (FR-09/PG-401) | Off by default; only an explicit `--assist` flag plus a strict, fail-closed policy matching report source and exact repository enables it. Model endpoint/key/model are operator-supplied (BYO); key from file only; endpoint HTTPS or loopback HTTP; redirects, environment proxies, embedded credentials and fragments refused; request/response/content sizes and timeouts bounded. Report/output are labelled untrusted data; model output must be strict JSON `run`/`recipe`/`stop` (strict unknown-field rejection). `run` executes only via the hardened Docker sandbox with network disabled; `recipe` is validated by the existing recipe package and verified deterministically through the normal pipeline. All requests/actions/results are redacted best effort and logged standalone and as `logs/assist.log`; a bundle limitation records assistant use. Reports with a recipe skip the model. | Prompt injection in report text or command output can steer the model to propose useless or malicious commands; those commands are still confined to the sandbox with network disabled and logged, but the operator should review the recipe/action log. Opted-in report text and redacted output leave the host to the selected model endpoint and are subject to that provider's handling. Model output is untrusted; API cost/availability and key-file protection are the operator's responsibility. Policy matching is exact with no wildcards, and agent commands cannot be granted network access. |
| Prompt injection in reports/logs | No LLM or agent runs in the core path; text is parsed structurally or shown as log data. Optional assistant mode treats report text and all command output as untrusted data, restricts output to a strict JSON action protocol, runs commands only in the hardened sandbox, and records a mandatory limitation; the verdict stays deterministic. | A manipulated model can waste steps or propose bad sandbox commands within the operator-configured `max_steps`/sandbox limits; it cannot execute host commands, read host files directly, use host secrets (none are passed) or access the network from the sandbox. Review assistant logs before relying on a proposed recipe. |
| Supply chain | Small dependency set: `yaml.v3` (config, policy, Compose), `jsonschema/v5` (embedding schema 0.1.0), `modernc.org/sqlite` for local history, `cloudflare/circl` for ML-DSA-65, and the standard library for Ed25519, the optional assistant HTTP client and everything else. No Docker SDK, no model SDK, no telemetry; no network client is used unless the operator explicitly enables `--assist` against their endpoint. | Module downloads at build time, container images, registries, operator-supplied build definitions/contexts and the chosen model endpoint remain trusted inputs. The PQC primitive depends on `circl` rather than ProofGate-written crypto; review and update the pinned module for production use. |

## Operator guidance

- Use a dedicated local/CI host or disposable VM for hostile reports. Docker
  reduces risk; it is not a hard multi-tenant security boundary.
- Do not run against a repository/commit that contains live secrets. Treat all
  bundles, logs and artifacts as sensitive data.
- Pull the image explicitly and pin it by `sha256` digest, or pass `--pull`
  with `--image` for an explicit digest-pinned pull. ProofGate never pulls
  implicitly and never runs the report's `subject.base_image` unless you pass
  `--use-report-image`; avoid that flag for reports from untrusted sources.
- Treat Dockerfiles, build contexts, Compose files and devcontainer files as
  trusted code: `docker build` runs them on the Docker builder. Review them,
  keep the build context minimal, and never place secrets in the context or
  Dockerfile. Build RUN steps have no network by default; use
  `--allow-build-network` only when a dependency fetch is explicitly intended.
- The recorded `base_image_digest` for a built image is the local image ID
  (content identity), not registry provenance or a signature. Verify image
  provenance separately if that matters to your threat model.
- Use `--assist` only when sending the opted-in report text and redacted
  sandbox output to your chosen model endpoint is permitted by your data
  policy. Keep the API key file mode `0600` and outside repositories; the key
  is never put in the container or bundle. Keep `assist-policy.yml` narrow
  (exact source/repository allowlists and small `max_steps`), review the
  standalone `assist.log` and bundle `logs/assist.log`, and treat any proposed
  recipe as untrusted until it passes normal deterministic verification.
- The assistant sandbox network cannot be enabled by policy; `--assist` is
  not a way to grant a reproducer network access.
- Protect the signing private key; publish only the public key. Verify signed
  bundles with a public key obtained through a trusted channel. Without a key,
  `bundle verify` checks consistency, not authenticity.
- `bundle verify` checks each log file beside `bundle.json` against the
  SHA-256 and size recorded in the bundle and fails on any mismatch, so read
  logs only from a bundle directory that passed `bundle verify`. With
  `--allow-missing-artifacts`, absent logs are reported as not checked; logs
  obtained some other way are not covered by the signature.
- Review the recipe and expected exit codes before trusting a verdict. This
  slice uses exit-code expectations, not semantic exploit proofs.
- Keep Docker, the host kernel, container runtimes and the Go toolchain
  patched. On a host where stronger isolation is available, set `isolation`:
  `gvisor` (requires daemon runtime `runsc`), `docker_rootless` (requires the
  daemon to report `name=rootless` in SecurityOptions), or `other` with
  `container_runtime` naming a daemon-registered runtime such as
  `kata-runtime`. Preflights fail closed with no fallback. These are defense
  in depth, not certificates; ProofGate does not install/configure backends,
  provide direct Firecracker/Kubernetes execution, detect rootless mode by
  socket ownership or attest runtime identity. Image builds remain on the
  Docker builder regardless of the verification isolation profile.

## Explicitly out of scope in this slice

- Multi-tenant hosted execution, untrusted network access, implicit/automatic
  image pulling, devcontainer features/lifecycle commands/mounts, Compose
  runtime semantics or multi-file overrides, build args/secrets/SSH forwarding,
  untrusted Dockerfile builds inside the hardened verification container, and
  container image provenance/SBOM checks.
- Hard guarantees against kernel/container escape, side-channel isolation,
  GPU/device access, host filesystem isolation from a compromised daemon,
  backend installation/configuration, direct Firecracker/Kubernetes execution
  or runtime attestation. The optional gVisor/rootless/custom-runtime profiles
  are defense in depth only; custom runtimes are registered with Docker by the
  operator.
- Implicit/default LLM use, built-in model providers or SDKs, streaming or
  arbitrary tool-calling APIs, network access for agent-run commands, automatic
  application of a proposed recipe outside normal verification, automatic
  exploitation, live-target scanning, auto-closing reports, reporter
  reputation.
- Cosign/Sigstore signing backends, pure ML-DSA-only signing, key rotation/revocation, HSM storage and timestamping/transparency logs. Ed25519 and hybrid Ed25519 + ML-DSA-65 signatures are implemented; see [signatures.md](signatures.md).

See [ROADMAP.md](../ROADMAP.md) for the tickets that cover the deferred work.
