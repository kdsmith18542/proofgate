# Verification history

ProofGate records each completed verification in a local SQLite database, so you can review earlier runs and spot repeated reports. Nothing is sent over the network.

The default path is `.proofgate/history.db`. A history failure prints a warning and does not affect the bundle.

## What is stored

- Row ID and UTC timestamps
- Repository, base commit and patched commit
- SHA-256 of the report file
- Bundle ID and absolute path to `bundle.json`
- Verdict and patch-check result

Report text, claim summaries, logs, keys and environment variables are not stored.

## Commands

```sh
proofgate history list --repo github.com/example/checkout-api --verdict reproduced
proofgate history show 7
proofgate history prune --older-than-days 30
```

| `list` filter | Matches |
|---|---|
| `--repo` | Exact repository identifier |
| `--report-sha256` | Report file hash, 64 lowercase hex characters |
| `--verdict` | One verdict |
| `--since`, `--until` | RFC 3339 time or `YYYY-MM-DD`, in UTC |
| `--limit` | Number of rows, 1 to 500; default 20 |

Filters combine with AND, and results are newest first. All commands accept `--json`, `--db PATH` and `--config FILE`.

A report whose text has changed has a different hash. Repeated rows with the same bundle ID recorded the same observations.

## Retention

Set `history_path` and `retention_days` in `proofgate.yml`:

- `history_path: ""`, or `--no-history` on `verify` and `patch-check`, turns recording off.
- `retention_days` (0 to 3650, default 90) removes older rows after each recorded verification. `0` keeps them forever.

Pruning removes database rows only. Bundles and logs stay on disk until you delete them.

## Privacy

The database is not encrypted. Repository names, report hashes and local paths can be sensitive, so protect the file and do not publish it.
