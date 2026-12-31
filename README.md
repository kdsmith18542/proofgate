# ProofGate

ProofGate checks whether a vulnerability report can be reproduced before anyone spends time triaging it. It runs the report's reproducer in an isolated Docker container against the vulnerable commit and, when one is given, the patched commit. It then writes an evidence bundle with a clear verdict, which can be signed.

**Status:** early development. No release has been published, and the CLI, configuration and bundle format may change.

## What it does

- Reads reports as JSON, Markdown, or exported GitHub issue and advisory payloads. See [report formats](examples/reports/README.md).
- Runs the reproducer several times per phase with no network, a read-only root filesystem, a non-root user, dropped capabilities and resource limits.
- Decides the verdict with fixed rules based on exit codes. No language model is involved in the verdict.
- Writes `bundle.json`, a Markdown summary and redacted logs, validated against a [JSON Schema](schemas/evidence-bundle.schema.json).
- Signs bundles with Ed25519, or with a hybrid of Ed25519 and ML-DSA-65 for post-quantum protection.
- Runs as a CLI or a [GitHub Action](docs/github-action.md), with optional [label and follow-up routing](docs/policy.md).

ProofGate does not find vulnerabilities, generate exploits, test live systems or close reports.

## Quick start

You need Go 1.27.5 or newer, Git, and a running Docker daemon. From the repository root:

```sh
go build -o bin/proofgate ./cmd/proofgate
./examples/demo/run-demo.sh
```

The demo creates a small vulnerable project and a patch, verifies both, signs the result and checks the signature. It pulls an Alpine image unless `PROOFGATE_DEMO_IMAGE` names a local one.

To check the example bundle without Docker:

```sh
bin/proofgate bundle verify --bundle examples/evidence-bundle.example.json
```

The [quickstart guide](docs/quickstart.md) covers verifying your own report.

## Commands

| Command | Purpose |
|---|---|
| `proofgate verify` | Run a report's reproducer and write a bundle |
| `proofgate patch-check` | The same, but a patched commit is required |
| `proofgate bundle verify` | Check a bundle's schema, ID, logs and signature |
| `proofgate policy validate`, `policy evaluate` | Check a routing policy or apply it to a verdict |
| `proofgate history list`, `show`, `prune` | Query or prune the local verification history |
| `proofgate keygen` | Create a signing key pair |
| `proofgate version` | Print the version |

Run `proofgate help <command>` for flags.

## Verdicts and exit codes

| Exit code | Verdict | Meaning |
|---:|---|---|
| 0 | `reproduced` | Every run on the vulnerable commit showed the claimed signal |
| 2 | `not_reproduced` | No run showed the signal under the recorded conditions |
| 3 | `needs_information` | The report, recipe, image or commit is missing or invalid; no bundle is written |
| 4 | `inconclusive` | Runs timed out, failed or disagreed |
| 1 | none | Usage, configuration, Docker, signing or other operational error |

`not_reproduced` does not mean the report is false. A failed patch check does not change the exit code; it is recorded as `patch_check.passed: false` in the bundle.

## Security

- Docker is not a hard boundary against a targeted kernel or container escape. Run hostile reports on a dedicated host or disposable VM, and consider an [isolation profile](docs/architecture.md#isolation-profiles) such as gVisor.
- Log redaction is best effort. Treat bundles and logs as sensitive.
- A bundle ID identifies content but does not prove who produced it. Only a signature checked with a trusted public key does.
- Only use ProofGate on repositories and reports you are authorized to test.

The [threat model](docs/threat-model.md) lists the controls and remaining risks.
To report a vulnerability in ProofGate itself, follow [SECURITY.md](SECURITY.md).

## Documentation

- [Quickstart](docs/quickstart.md)
- [Architecture](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Signatures and keys](docs/signatures.md)
- [GitHub Action](docs/github-action.md)
- [Policy routing](docs/policy.md)
- [Verification history](docs/history.md)
- [Examples](examples/README.md)

## Development

```sh
go test -race ./...
go vet ./...
gofmt -l .
```

These tests run offline and do not need Docker. The [quickstart](docs/quickstart.md#live-docker-tests) describes the live Docker tests.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
