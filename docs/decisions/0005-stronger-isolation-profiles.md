# ADR 0005 — Opt-in stronger container isolation profile (gVisor/runsc) (PG-402)

- **Status:** Accepted
- **Date:** 2026-12-16
- **Decision owner:** Project owner (delegated implementation)

## Context

Docker's default runtime shares the host kernel and is not a hard security
boundary against a targeted kernel/container escape. PG-402 calls for stronger
isolation (for example gVisor or Firecracker) for higher-assurance runners.
The environment schema already allows isolation values including `docker`,
`docker_rootless`, `gvisor`, `firecracker` and `other`, but the CLI only
recorded `docker` and never selected a Docker runtime.

Silently falling back to runc when stronger isolation is requested would be
worse than not supporting it: a bundle could claim protection it did not have.
Firecracker/Kata need extra host infrastructure outside a plain Docker CLI and
cannot be validated on this host/CI, so this slice adds the smallest accurate,
fail-closed profile.

## Decision

1. **Isolation profiles.** Add strict config key `isolation` (default
   `docker`) and CLI flag `--isolation` (overrides config). Accepted values
   are `docker` and `gvisor`. Unknown values fail closed as usage/config
   errors.
2. **Runtime mapping.** `docker` uses the daemon default (no explicit
   `--runtime` flag; existing argv unchanged) and records
   `environment.isolation: "docker"`. `gvisor` maps to Docker runtime `runsc`;
   every verification and assistant-run sandbox container gets
   `--runtime=runsc`, and the bundle records `environment.isolation: "gvisor"`.
3. **Preflight daemon check, no fallback.** Before snapshots, image building,
   assistant calls or any run, the runner queries
   `docker info --format '{{json .Runtimes}}'` and requires the requested
   runtime name to be present. Missing runtimes, malformed output, daemon
   errors or a runner that cannot verify runtimes fail operationally (exit 1)
   with no bundle and no fallback to runc.
4. **Scope and honest documentation.** The profile applies to verification
   containers and assistant exploration commands; explicit image builds still
   run Dockerfile instructions on the Docker builder with the daemon's build
   runtime. A bundle built with `isolation: gvisor` carries a limitation
   stating that gVisor is defense in depth, not a certification against all
   escape classes. Firecracker/Kata, rootless Docker detection, Kubernetes
   execution and per-run runtime attestation remain out of scope.
5. **Runtime names stay argv-safe.** The sandbox validates requested runtime
   names (`[A-Za-z0-9][A-Za-z0-9_.-]*`, max 128 bytes) and passes them as a
   single `--runtime=...` argv element before the image.

## Consequences

- Operators with `runsc` registered in Docker can opt into gVisor without
  changing verification semantics; bundles record the selected profile and add
  an honest limitation.
- Existing default behavior and bundles are unchanged (`docker`, no runtime
  flag).
- Unit tests use an injected fake Docker CLI to verify the preflight command,
  missing/malformed runtime failures, `--runtime=runsc` on verification and
  assistant containers, and the recorded bundle environment/limitation. No
  live gVisor runtime is installed in CI, so this slice is not live-validated
  under gVisor; operators should validate `runsc` on their own host.
- Firecracker/Kata or other stronger backends can be added later as additional
  explicit profiles without silently changing `docker`.
- CI run `49899990458` passed Go checks with the new fake-Docker tests. Its
  Docker live job was blocked before tests by Docker Hub 429/authentication
  errors while pulling the test image, so live gVisor validation remains
  pending on a host with `runsc` and the prior run `49893579267` remains the
  last Docker live check pass for unchanged sandbox behavior.
