# Development

## Layout

| Path | Contents |
|---|---|
| `cmd/proofgate` | CLI entry point |
| `internal/cli` | Commands, flags, exit codes and log-safe diagnostics |
| `internal/config` | Strict YAML configuration and defaults |
| `internal/ingest` | Report parsing for JSON, Markdown, GitHub issue and advisory exports |
| `internal/recipe` | Recipe defaults and validation |
| `internal/workspace` | Read-only git archive snapshots and confined symlink handling |
| `internal/imagepin` | Digest-pinned image reference validation |
| `internal/imagebuild` | Sandbox image pulls, Dockerfile, Compose and dev container planning |
| `internal/sandbox` | Docker runner, isolation checks, limits and cleanup |
| `internal/verifier` | Run classification, verdicts and patch checks |
| `internal/evidence` | Bundle creation, canonical JSON, bundle ID, signing, verification and Markdown |
| `internal/redact` | Best-effort secret redaction |
| `internal/policy` | Declarative verdict routing |
| `internal/history` | SQLite history and metadata-only retention |
| `internal/assist` | Optional recipe completion by a model and its allowlist policy |
| `internal/model` | Shared types |
| `internal/version` | Build identity (`Version` and `Commit`) |
| `schemas` | Embedded evidence bundle JSON Schema |
| `action.yml` | Composite GitHub Action |
| `scripts/ci-conformance.sh` | Live Docker conformance gate and cross-verification artifacts |
| `examples`, `docs` | Public examples, demo and documentation |

## Building and testing

ProofGate uses Go 1.27.5 (pinned in `go.mod`). Build and test from the
repository root:

```sh
gofmt -l .
go vet ./...
go test -race ./...
go build -o bin/proofgate ./cmd/proofgate
```

The race detector needs a C toolchain. Unit tests run offline on Linux, macOS
and Windows and do not need Docker. They cover report parsing, recipe and
config validation, snapshots and symlink confinement, sandbox command building
with an injected Docker CLI, verdict rules, evidence canonicalization and
signing (Ed25519 and hybrid), policy routing, history, image source planning
and the optional assistant with local fake servers.

Check the shipped example bundle without Docker:

```sh
bin/proofgate version
bin/proofgate bundle verify --bundle examples/evidence-bundle.example.json
```

Strict policy parsing and report ingestion have fuzz targets (`FuzzParse` and
`FuzzParseReport`). Their seed corpora run as part of `go test`; run longer
sessions with:

```sh
go test -fuzz=FuzzParse -fuzztime=10s ./internal/policy
go test -fuzz=FuzzParseReport -fuzztime=10s ./internal/ingest
```

## Live Docker tests

The live tests and conformance gate need a Docker daemon running Linux
containers and a locally available digest-pinned image. Pulling is explicit:

```sh
IMAGE="alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
docker pull "$IMAGE"

PROOFGATE_LIVE_IMAGE="$IMAGE" \
  go test -p 1 -v ./internal/sandbox ./internal/cli -run 'TestLive' -timeout 8m

PROOFGATE_DEMO_IMAGE="$IMAGE" ./examples/demo/run-demo.sh
```

To exercise a stronger isolation profile that your Docker host supports:

```sh
PROOFGATE_LIVE_IMAGE="$IMAGE" PROOFGATE_LIVE_ISOLATION=gvisor \
  go test -p 1 -v ./internal/sandbox -run TestLiveStrongerIsolation
```

For `PROOFGATE_LIVE_ISOLATION=other`, also set
`PROOFGATE_LIVE_CONTAINER_RUNTIME`.

## Conformance gate

`scripts/ci-conformance.sh` runs a real-Docker end-to-end gate and writes
cross-verification artifacts. It requires Docker, git, python3 and
`PROOFGATE_LIVE_IMAGE` set to a locally available digest-pinned image:

```sh
PROOFGATE_LIVE_IMAGE="$IMAGE" bash scripts/ci-conformance.sh
```

The script creates a synthetic two-commit repository and produces signed
bundles for `reproduced`, `not_reproduced`, `inconclusive` and a rotated key
case. It checks positive and negative paths: Ed25519 and hybrid signatures,
key rotation, revoked keys, wrong-key rejection, bundle and log tampering,
bundle-less `needs_information`, and policy routing. Public artifacts and a
`summary.json` are written under `PROOFGATE_GATE_OUT` (default
`artifacts/ci-gate`).

Environment variables:

- `PROOFGATE_BIN`: existing binary to test; otherwise the script builds one.
- `PROOFGATE_LIVE_IMAGE`: required digest-pinned local image.
- `PROOFGATE_GATE_OUT`: output directory.
- `PROOFGATE_GATE_PLATFORM`: platform label recorded in `summary.json`.

## Private notes

Interview notes, feedback, contact details and other material that should not
be public belong in `docs/private/`. That folder is ignored by git via
`/docs/private/` in `.gitignore` and is not part of the repository, CI or any
build. Local agent instruction files (`AGENTS.md`, `CLAUDE.md`) are ignored in
the same way. Never put real credentials, tokens or customer data in tracked
files or tests.

## Pull requests

`main` is protected. Work on a branch and open a pull request; do not push
directly to `main`. The required check is `Go checks`, and it must pass against
the current `main`. Conversations must be resolved and the history must stay
linear (squash or rebase merge; no merge commits). Force pushes and branch
deletion are blocked, including for administrators.

## Continuous integration

`.github/workflows/ci.yml` runs on pushes to `main`, pull requests and manual
dispatch:

| Job | What it checks |
|---|---|
| `test` | Native tests, formatting and vet on Linux x64/ARM64, macOS Intel and Windows; race on Linux and macOS, no race on Windows; builds the CLI and verifies the shipped example bundle; records platform status |
| `vulnerabilities` | Runs `govulncheck` and fails when ProofGate can reach a known vulnerability |
| `package` | Cross-compiles six archives (Linux x64/ARM64, macOS x64/ARM64, Windows x64/ARM64); checks contents, Linux binary version and commit, and writes per-archive `.sha256` files plus `SHA256SUMS` |
| `docker_live` | On Linux x64 and ARM64: pulls and pins the test image, runs live sandbox and CLI tests, runs the signed demo, runs the conformance gate and uploads gate artifacts |
| `action` | On Linux x64 and ARM64: runs the root GitHub Action on synthetic reproduced (signed) and not-reproduced reports; checks outputs, signature, artifacts and `fail-on-not-reproduced` |
| `cross_verify` | Downloads packages and gates on Linux x64/ARM64, macOS Intel and Windows; runs the packaged binary and example verification; verifies both Linux archives' bundles, signatures, policy routing, revocation and tamper rejection, including cross-runner key mismatch |
| `coverage` | Requires every platform test status, both live gates, all six archives and checksum verification; writes a platform coverage table to the step summary |
| `go_checks` | Required status check; passes only when every job above succeeds |

`.github/workflows/apple-silicon.yml` runs formatting, vet, race tests and a
CLI smoke check on an Apple silicon Mac nightly. It does not run Docker.

The `action` job exercises the root action from a separate checkout path, as a
caller repository would. `.github/workflows/proofgate-demo.yml` and
`.github/workflows/proofgate-policy-demo.yml` are label/manual-dispatch callers
for live issue and policy routing. Actions in the workflows and in `action.yml`
are pinned to full commit SHAs, and Dependabot keeps them current in weekly
grouped pull requests.

## Release archives

The `package` job produces six archives:

```text
proofgate_<version>_linux-amd64.tar.gz
proofgate_<version>_linux-arm64.tar.gz
proofgate_<version>_macos-amd64.tar.gz
proofgate_<version>_macos-arm64.tar.gz
proofgate_<version>_windows-amd64.tar.gz
proofgate_<version>_windows-arm64.tar.gz
```

Each contains the binary (`proofgate` or `proofgate.exe`), `README.md` and
`LICENSE`, plus a `.sha256` file beside the archive and a combined
`SHA256SUMS` in the CI artifact. The version comes from
`internal/version/version.go` (currently `0.1.0`) and the commit from
`git rev-parse --short HEAD`; both are injected with
`-X proofgate/internal/version.Version` and
`-X proofgate/internal/version.Commit`.

## Releases

`.github/workflows/release.yml` creates GitHub releases manually and only
publishes packages that CI built and tested for the current commit on `main`.
No release has been published yet.

1. In a pull request, update `Version` in `internal/version/version.go` and add
   or update the section in [CHANGELOG.md](../CHANGELOG.md).
2. Merge, wait for CI to pass on `main`, then rehearse the release. This checks
   the version, successful CI run, all six packages, checksums, packaged binary
   version and commit, example bundle verification, and tag availability, and
   publishes nothing:

   ```sh
   gh workflow run release.yml -f version=0.1.0
   ```

3. Publish the same version:

   ```sh
   gh workflow run release.yml -f version=0.1.0 -f publish=true
   ```

The workflow creates tag `v<version>` and a GitHub release with the archives,
checksum files and release notes. A version with a suffix such as `-rc.1` is
marked as a pre-release.

## Limitations

- Docker with Linux containers is the only supported runtime. Live Docker
  checks cover Linux x64 and ARM64 with the pinned Alpine image, not arbitrary
  images or Docker versions.
- The non-default isolation profiles are verified against a simulated Docker
  CLI, not on a live host.
- macOS and Windows CI cover unit tests, cross-compiled packages and
  non-Docker CLI behavior (version and example bundle verification). macOS
  ARM64 and Windows ARM64 are not separately exercised by the live Docker gate;
  macOS ARM64 runs tests nightly without Docker. The GitHub Action job runs on
  Linux x64 and ARM64 only.
- The assistant is off by default and tested against local fake endpoints;
  model quality and provider behavior are outside the deterministic core.
