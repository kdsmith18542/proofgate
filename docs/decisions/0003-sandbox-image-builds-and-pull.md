# ADR 0003 — Sandbox image builds and explicit digest-pinned pulls (FR-02)

- **Status:** Accepted
- **Date:** 2026-12-16
- **Decision owner:** Project owner (delegated implementation)

## Context

FR-02 requires building a sandbox environment from a user-supplied Dockerfile/
devcontainer, Compose file, or prebuilt image digest, recording the image
digest, keeping network disabled by default, not mounting host secrets, and
producing a clear `needs_information`/error result when a build fails.

The report file is untrusted. Letting report content choose host build paths,
Compose runtime settings or devcontainer features would let a report read host
files or run builder-time code with operator privileges. Full Compose and
devcontainer semantics also include runtime mounts, privileges, secrets,
lifecycle commands and multi-file overrides that conflict with ProofGate's own
hardened verification container.

## Decision

1. **Only operator-supplied image sources are accepted.** Build paths and
   `--pull` come from CLI flags/config (and corresponding GitHub Action inputs),
   never from the report. `--image` is the operator's prebuilt reference.
   `subject.base_image` is ignored unless the operator passes
   `--use-report-image`; that image is local-only, never pulled, and recorded
   as a bundle limitation (amended: an untrusted report must not choose the
   environment its own reproducer runs in).
2. **Four explicit sources:** prebuilt digest-pinned image (local-only unless
   `--pull`), explicit digest-pinned `repo@sha256:...` pull, Dockerfile plus
   build context, and a strict subset of Compose YAML or devcontainer.json.
   `--pull` never applies to mutable tags or local image IDs.
3. **Strict subsets fail closed.** Compose extracts only the selected service's
   digest-pinned `image` or `build.{context,dockerfile,target}`; runtime
   Compose settings are ignored and other build keys are rejected.
   devcontainer.json accepts JSONC comments/trailing commas and only `name`,
   `image`, `build.{dockerfile,context,target}` or a single
   `dockerComposeFile` + `service`; features, mounts, runArgs, lifecycle
   commands and unsupported build fields are rejected. Malformed, ambiguous or
   unsupported definitions map to `needs_information` (exit 3) with no bundle.
4. **Hardened explicit builds.** ProofGate invokes `docker build` as argv with
   `--file`, `--iidfile`, `--pull=false`, `--label=proofgate.managed=true`,
   `--network=none` by default, and no `--build-arg`, `--secret`, `--ssh` or
   entitlement flags. `--allow-build-network` is an explicit opt-in for
   dependency-fetching builds; verification containers always run with
   `--network=none`. Builds have a bounded log and a configurable timeout
   (`build_timeout_seconds`, default 600). Pull/build failures are operational
   errors (exit 1) with no bundle.
5. **Identity is recorded.** Built images are resolved through `--iidfile` to a
   local `sha256:<64 hex>` image ID and used by the sandbox runner;
   prebuilt/pulled images record the requested digest. This value is written to
   `subject.base_image_digest`. Build/pull output is capped, redacted best
   effort and stored as an optional `logs/build.log` artifact (including
   truncation/redaction markers). The 0.1.0 evidence schema is unchanged.
6. **Builds are not inside the verification sandbox.** Dockerfile `RUN`
   instructions execute on the operator's Docker builder and can read the
   operator-supplied build context. Documentation and a mandatory bundle
   limitation state this; the build definition/context is a trusted input.

## Consequences

- FR-02 is implemented without changing evidence schema 0.1.0 or adding a new
  dependency (Compose is parsed as YAML with the existing `yaml.v3`).
- The report cannot select host files, enable build network, or pass build args
  or secrets.
- Devcontainer features/lifecycle hooks/mounts, Compose runtime semantics and
  multi-file overrides, build args/secrets/SSH, implicit pulls, and image
  provenance/SBOM checks remain explicitly out of scope.
- Live Dockerfile/Compose/devcontainer build tests run in the GitHub Actions
  Docker live-checks job (validated in CI run `49880338557`); unit tests use an
  injected fake Docker CLI.
