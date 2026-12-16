# ADR 0006 — Rootless Docker and custom-runtime isolation profiles (PG-402 continuation)

- **Status:** Accepted
- **Date:** 2026-12-16
- **Decision owner:** Project owner (delegated implementation)

## Context

ADR 0005 added fail-closed `isolation: docker` (daemon default) and
`isolation: gvisor` (Docker `runsc`). Operators also run rootless Docker
daemons and may have a daemon-registered runtime such as `kata-runtime`
(Kata Containers, optionally using Firecracker) or another isolation runtime.
ProofGate should support these without claiming a backend it cannot verify or
silently falling back to a weaker daemon/runtime.

## Decision

1. **Profiles.** Extend strict `isolation` config and `--isolation` to
   `docker` (default), `docker_rootless`, `gvisor` and `other`. Unknown values
   fail closed. `environment.isolation` records the schema enum value:
   `docker`, `docker_rootless`, `gvisor` or `other`.
2. **Custom runtime config.** Add strict config key `container_runtime` and
   CLI flag `--container-runtime NAME`. It is accepted only with
   `isolation: other`, must be non-empty and must match the sandbox's safe
   runtime-name grammar (`[A-Za-z0-9][A-Za-z0-9_.-]*`, max 128 bytes). `docker`,
   `docker_rootless` and `gvisor` reject `container_runtime`; `gvisor` remains
   fixed to `runsc`.
3. **Rootless preflight.** `docker_rootless` queries
   `docker info --format '{{json .SecurityOptions}}'` and requires an entry
   equal to `name=rootless`. Missing/unparseable output, daemon errors, a
   rootful daemon or a runner that cannot verify rootless mode fails
   operationally (exit 1, no bundle) with no fallback to a rootful daemon. No
   `--runtime` flag is added; the bundle carries a rootless limitation.
4. **Custom-runtime preflight.** `other` requires `container_runtime` to be
   listed by `docker info --format '{{json .Runtimes}}'` (the existing
   `CheckRuntime` path) and passes `--runtime=<name>` to verification and
   assistant sandbox containers. Failure exits 1 with no bundle and no
   fallback. Bundles record `environment.isolation: "other"` and a limitation
   naming the runtime and stating that ProofGate verified registry presence but
   did not attest the underlying implementation, configuration or isolation
   guarantees.
5. **Scope.** Kata/Firecracker isolation can be used only through a runtime
   already registered with the operator's Docker daemon (for example
   `kata-runtime`); ProofGate does not install/configure the runtime or VMM,
   does not implement direct Firecracker/Kubernetes execution, does not detect
   rootless mode by socket ownership and does not attest runtime identity.
   Image builds remain on the Docker builder. All new paths are unit-tested
   with the fake Docker CLI/runner; live backends require operator host
   validation.

## Consequences

- Operators with rootless Docker or a registered isolation runtime can select
  them explicitly and get accurate `environment.isolation` values and honest
  limitations, while the default remains unchanged.
- Config/flag combinations fail closed early (for example `other` without a
  runtime, or `container_runtime` with `gvisor`).
- Runtime/security-option failures happen before snapshots, image work,
  assistant calls or any sandbox run, so no misleading bundle is written.
- ADR 0005's gVisor profile remains unchanged; ADR 0005's scope note listing
  rootless detection/Kata as out of scope is extended by this ADR as described
  above (no runtime attestation or backend configuration).
- Validated locally with `go test -race ./...`, `go vet ./...`, `gofmt -l .`
  and the CLI help smoke test. CI run `49902047513` passed Go checks; its
  Docker live job was blocked before tests by Docker Hub 429/authentication
  errors during `alpine` pull, so live rootless/Kata/gVisor runs remain
  operator-host validation items.
