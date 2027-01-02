# ProofGate

[![CI](https://github.com/kdsmith18542/proofgate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kdsmith18542/proofgate/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/kdsmith18542/proofgate?color=blue)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/kdsmith18542/proofgate)](go.mod)
[![Security Policy](https://img.shields.io/badge/security-policy-blue.svg)](SECURITY.md)

**Deterministic, sandboxed verification and signed evidence bundles for vulnerability reports.**

ProofGate checks whether a vulnerability report can be reproduced before anyone spends time triaging it. It runs the report's reproducer in an isolated Docker container against the vulnerable commit and, when one is given, the patched commit, then writes an evidence bundle with a clear verdict that can be signed.

No reproducible proof, no triage.

**Status:** version 0.1.0, early development. The CLI, configuration and bundle format may change between versions.

## What it does

- Ingests reports as normalized JSON, Markdown, or exported GitHub issue and advisory payloads; never fetches report URLs. See [report formats](examples/reports/README.md).
- Runs each reproducer repeatedly in a fresh Docker container with no network, a read-only root filesystem, a non-root user, dropped capabilities and resource limits.
- Applies deterministic verdict rules based on exit codes; no language model is involved in the core verification path.
- Writes `bundle.json`, a Markdown summary and redacted logs, validated against a versioned [JSON Schema](schemas/evidence-bundle.schema.json).
- Signs bundles with Ed25519, or with a hybrid Ed25519 + ML-DSA-65 scheme for post-quantum protection.
- Runs as a CLI or a [GitHub Action](docs/github-action.md), with optional [policy routing](docs/policy.md), [local history](docs/history.md) and off-by-default BYO-key [assisted completion](docs/architecture.md#assisted-completion).

ProofGate does not find vulnerabilities, generate exploits, test live systems, close reports or send telemetry.

## Quick start

Requirements: Go 1.27.5 or newer, Git, and a running Docker daemon.

```sh
go build -o bin/proofgate ./cmd/proofgate
./examples/demo/run-demo.sh
```

The demo creates a small vulnerable project and a patch, verifies both, signs the result and checks the signature. It pulls an Alpine image unless `PROOFGATE_DEMO_IMAGE` names a local one.

Verify the shipped example bundle without Docker:

```sh
bin/proofgate bundle verify --bundle examples/evidence-bundle.example.json
```

See the [quickstart guide](docs/quickstart.md) to verify your own report.

## Commands

| Command | Purpose |
|---|---|
| `proofgate verify` | Run a report's reproducer and write a bundle |
| `proofgate patch-check` | Verify with a required patched commit |
| `proofgate bundle verify` | Check a bundle's schema, ID, log files and signature |
| `proofgate policy validate`, `policy evaluate` | Validate or apply a routing policy |
| `proofgate history list`, `show`, `prune` | Query or prune local verification history |
| `proofgate keygen` | Create a signing key pair (`ed25519` or `hybrid`) |
| `proofgate version` | Print the version |

Run `proofgate help <command>` for flags.

## Verdicts and exit codes

| Exit code | Verdict | Meaning |
|---:|---|---|
| 0 | `reproduced` | Every run on the vulnerable commit showed the claimed signal |
| 2 | `not_reproduced` | No run showed the signal under the recorded conditions |
| 3 | `needs_information` | Report, recipe, image or commit is missing or invalid; no bundle is written |
| 4 | `inconclusive` | Runs timed out, failed or disagreed |
| 1 | none | Usage, configuration, Docker, signing or other operational error |

`not_reproduced` does not mean the report is false. A failed patch check does not change the exit code; it is recorded as `patch_check.passed: false` in the bundle.

## Security

- Containers run without network by default; images are only pulled with explicit `--pull`, and build steps have no network unless `--allow-build-network` is passed.
- Docker is not a hard boundary against a targeted kernel or container escape. Run hostile reports on a dedicated host or disposable VM, and consider an [isolation profile](docs/architecture.md#isolation-profiles) such as gVisor.
- Log redaction is best effort. Treat bundles and logs as sensitive.
- A bundle ID identifies content but does not prove who produced it. Only a signature checked with a trusted public key does.
- Only use ProofGate on repositories and reports you are authorized to test.

See the [threat model](docs/threat-model.md) for controls and remaining risks. Report vulnerabilities in ProofGate itself through [SECURITY.md](SECURITY.md).

## Limitations

- Docker with Linux containers is the only supported runtime. macOS and Windows build the CLI, but the live Docker checks run only on Linux x64 and ARM64.
- Non-default isolation profiles are tested against a simulated Docker CLI in CI, not on live hosts. Commits containing symbolic links are refused on Windows hosts.
- Verdicts use exit codes only; ProofGate does not scrape output for exploit proof.
- Log redaction is best effort, and bundles and logs should be treated as sensitive.
- Sigstore, HSM key storage, image provenance/SBOM checks and hosted multi-tenancy are not included.

## Documentation

| Page | Contents |
|---|---|
| [Quickstart](docs/quickstart.md) | Verify a synthetic report from start to finish |
| [Architecture](docs/architecture.md) | Verification flow, image sources, sandbox, verdicts and bundle format |
| [Threat model](docs/threat-model.md) | Controls, trust boundaries and remaining risks |
| [Signatures and keys](docs/signatures.md) | Ed25519 and hybrid Ed25519 + ML-DSA-65, rotation and revocation |
| [GitHub Action](docs/github-action.md) | Inputs, outputs, permissions and policy routing |
| [Policy routing](docs/policy.md) | Declarative verdict routing and fail-closed validation |
| [Verification history](docs/history.md) | Local SQLite history, queries and retention |
| [Examples](examples/README.md) | Demo project, reports, policy and sealed bundle |
| [Development](docs/development.md) | Layout, tests, live Docker gate, CI jobs and releases |
| [Changelog](CHANGELOG.md) | Current release state and changes |
| [Security policy](SECURITY.md) | Reporting vulnerabilities, scope and expectations |

## Development

```sh
go test -race ./...
go vet ./...
gofmt -l .
```

These tests run offline and do not need Docker. CI also runs [`govulncheck`](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck) to find known vulnerabilities in the Go packages. The [quickstart](docs/quickstart.md#live-docker-tests) describes the opt-in live Docker tests. See [Development](docs/development.md) for the package layout, conformance gate, CI jobs, packaging and release process.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
