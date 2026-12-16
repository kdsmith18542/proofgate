# Local verification history (PG-203)

ProofGate records completed local verifications in a SQLite database so a
maintainer can review prior runs, search by repository/report fingerprint/
verdict/date, and notice repeated or reopened reports. It is local-first: no
network call, no telemetry, and no report content is stored.

The default database is `.proofgate/history.db` (gitignored). It is written
after a bundle has been sealed, signed if requested, and written successfully.
History failures are printed as warnings and never discard or invalidate the
evidence bundle.

## What is stored

Only verification metadata:

- row ID and UTC `recorded_at` / `created_at` timestamps;
- `repo`, `base_commit`, optional `head_commit`;
- report SHA-256 fingerprint (`claim.report_sha256`);
- deterministic evidence `bundle_id`;
- verdict and patch-check evaluated/passed flags;
- absolute `bundle.json` path.

The database does **not** store report text, claim summaries, logs, log
excerpts, environment variables, signing keys or secrets. Bundle files and
logs remain the evidence artifacts; the case's report fingerprint lets a
maintainer connect repeated reports that have identical raw bytes. The row's
`bundle_path` lets them open the associated evidence.

SQLite uses the pure-Go `modernc.org/sqlite` driver (no cgo). The schema version
is stored in `PRAGMA user_version` (`1`); a database written by a newer schema
is refused rather than modified. Writes use one local connection and a busy
timeout.

## CLI

```sh
# Recent verifications (default limit 20)
proofgate history
proofgate history list

# Filters combine with AND
proofgate history list --repo github.com/example/checkout-api
proofgate history list --report-sha256 <64-hex-report-fingerprint>
proofgate history list --verdict reproduced
proofgate history list --since 2026-12-01 --until 2026-12-16
proofgate history list --limit 100 --json

# Full metadata for one row
proofgate history show 7
proofgate history show 7 --json

# Explicit pruning of history rows only (not bundle files/logs)
proofgate history prune --older-than-days 30
```

`--since`/`--until` accept RFC3339 timestamps or `YYYY-MM-DD` dates in UTC. A
date-only `--until` covers the whole UTC day. Results are newest recorded first.
`--db PATH` overrides the database path for any history command; `--config`
selects the YAML file used to find `history_path`.

Text output is a compact table (ID, recorded time, verdict, repo, report
fingerprint prefix, bundle ID prefix, patch result). `show` prints full hashes
and the bundle path. `--json` emits stable field names for automation.

## Configuration

In `proofgate.yml`:

```yaml
history_path: .proofgate/history.db   # relative to the working directory; "" disables recording
retention_days: 90                    # 0-3650; 0 keeps records forever; default 90
```

- `history_path: ""` or `proofgate verify --no-history` skips recording.
- After a successful record, when `retention_days > 0`, rows recorded strictly
  more than that many days ago are pruned automatically.
- Retention applies only to history rows. It never deletes evidence bundle
  directories, logs or artifacts. Manage local bundle files yourself, and use
  the GitHub Action's `retention-days` input for uploaded artifact expiry.
- `proofgate history prune --older-than-days N` performs the same row-only
  deletion explicitly. The threshold is based on `recorded_at` (UTC).

## Querying for repeated reports

Use `--report-sha256` for identical raw report bytes, or `--repo` with
`--verdict` to review a repository's verdict history. A report with revised
text has a different fingerprint; rows still share the repository and bundle
paths. A repeated row with the same bundle ID represents the same verification
observations (timestamps and durations are excluded from the deterministic
ID); different timestamps show repeated runs.

## Privacy and security notes

- History is local and metadata-only. It does not replicate report text or
  logs; storing the local bundle path necessarily reveals that path to anyone
  who can read the database.
- Protect the database with local filesystem permissions like any other local
  state. The parent directory is created with mode `0700` when missing.
- Report fingerprints can themselves be privacy-sensitive (they allow checking
  whether a known report is in the history). Do not share the database
  publicly.
- The `proofgate history` CLI validates filters (known verdicts, 64-hex report
  fingerprints) and uses parameterized SQL. It does not execute report content.
- Bundle/log redaction and size caps remain enforced by the evidence layer:
  logs are redacted before storage, capped by `log_limit_bytes`, and marked
  when truncated. History only references the resulting bundle ID/path and
  never receives the logs.

## Verified behavior

Package and CLI tests cover: schema creation/migration, add/list/get, exact
repository and report-fingerprint filters, verdict and inclusive date filters,
limit/ordering, persistence across reopen, row-only pruning, retention
auto-pruning, `--no-history`, and a verification with a canary token that
appears in neither history JSON nor the SQLite file. Existing evidence tests
cover canary redaction and truncated/oversized logs. See
[`internal/history/history_test.go`](../internal/history/history_test.go),
[`internal/cli/history_test.go`](../internal/cli/history_test.go), and the
PG-203 row in [ROADMAP.md](../ROADMAP.md#implementation-status).
