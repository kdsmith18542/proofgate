# Decision records

Short records of decisions that change how ProofGate is built or governed.

| ADR | Status | Decision |
|---|---|---|
| [0001](0001-owner-override-phase-0.md) | Accepted | Owner overrides the Phase 0 gate to start a narrow MVP slice; validation remains open. |
| [0002](0002-private-github-remote-and-docker-host.md) | Accepted | Private GitHub remote and CI; live Docker validation runs in GitHub Actions because Docker Desktop is not installable locally without OS upgrade and elevation. |
| [0003](0003-sandbox-image-builds-and-pull.md) | Accepted | Operator-supplied Dockerfile/Compose/devcontainer subsets and explicit digest-pinned pulls for FR-02; strict fail-closed subsets, disabled build network by default, bounded/redacted build log artifact, no schema change. |
| [0004](0004-optional-agent-assisted-completion.md) | Accepted | Optional FR-09/PG-401 agent-assisted completion: explicit `--assist` plus strict allowlist policy, BYO OpenAI-compatible endpoint/key file, sandbox-only commands with network disabled, deterministic verdict, bounded/redacted action logs, no schema change. |
| [0005](0005-stronger-isolation-profiles.md) | Accepted | PG-402 isolation profiles `docker` (default) and `gvisor` (Docker `runsc`); daemon runtime preflight, fail-closed no fallback, recorded `environment.isolation`, gVisor limitation, applies to verification and assistant sandbox commands. |
| [0006](0006-rootless-and-custom-runtime-isolation.md) | Accepted | Extend PG-402 with `docker_rootless` (daemon SecurityOptions rootless preflight) and `other` + `container_runtime` (e.g. kata-runtime, runtime preflight, `--runtime`, honest limitation); no runtime attestation or backend configuration. |
| [0007](0007-shared-redaction-hardening.md) | Accepted | Shared `internal/redact` package with expanded best-effort secret patterns, applied to evidence/assistant logs and sandbox/imagebuild/assistant error paths; no guarantee, no schema change. |
| [0008](0008-signing-key-rotation-and-revocation.md) | Accepted | Local signing key rotation (repeatable `--public-key`, scheme-safe selection) and fail-closed revocation (`--revoked-key-id`, `--revoked-keys-file`); operator-supplied trust metadata, no schema change, no HSM/transparency logs. |
