# Changelog

## 0.1.0 (unreleased)

Initial public pre-release. The CLI reports `proofgate 0.1.0`; no versioned
binary release has been published yet.

### Added

- CLI with `verify`, `patch-check`, `bundle verify`, `policy validate`,
  `policy evaluate`, `history list|show|prune`, `keygen` and `version`, plus
  strict YAML configuration and documented exit codes.
- Report ingestion for normalized JSON, Markdown, exported GitHub issue
  payloads and exported GitHub advisory payloads, with strict metadata,
  a 4 MiB cap and no URL fetching.
- Recipe validation for `shell`, `go_test` and `command` recipes, with 1 to 50
  runs per phase, timeouts, exit-code capture and bounded redacted logs.
- Read-only repository snapshots from `git archive`, with path traversal and
  resource limits. Symbolic links are accepted only when they stay inside the
  repository and no link is traversed while files are written.
- Deterministic Docker sandbox runner: ephemeral containers, no network,
  read-only root filesystem, non-root user, dropped capabilities,
  no-new-privileges, CPU/memory/PID/tmpfs/log limits and cleanup after success,
  failure and timeout. Optional `docker_rootless`, `gvisor` and custom-runtime
  isolation profiles fail closed when unavailable.
- Sandbox image selection from a local digest-pinned image, an explicit pull,
  a Dockerfile and build context, a restricted Compose build or digest-pinned
  image, a restricted `devcontainer.json`, or an opt-in report image. Builds
  have no network by default and reject build secrets, arguments and SSH agents.
- Deterministic verdict rules for `reproduced`, `not_reproduced`,
  `needs_information` and `inconclusive`, plus explicit patch-check rules and
  mandatory limitations in every bundle.
- Evidence bundle schema 0.1.0 with deterministic `bundle_id`, validated JSON,
  Markdown summary, redacted bounded log artifacts and inert rendering of
  report text in summaries and CI diagnostics.
- Ed25519 signing and verification, plus an optional hybrid
  `ed25519+ml-dsa-65` scheme with AND composition, domain separation,
  fail-closed key/scheme matching, trusted key sets and revoked-key lists.
- Declarative policy gate for verdict routing, labels and non-accusatory
  follow-up messages, with fail-closed validation and bundle-less
  `needs_information` handling.
- Local SQLite verification history storing metadata only, with filters,
  `--json` output, row-only retention and `--no-history`.
- GitHub Action with report or fetched issue payload input, optional explicit
  image pull or build sources, optional signing, bundle consistency checking,
  artifact upload, opt-in comments and policy routing.
- Optional, off-by-default BYO-key assisted completion for reports without a
  recipe, restricted by an exact allowlist policy and sandboxed tool steps.
- Deliberately vulnerable demo project and automated signed demo script.
- Cross-platform CI with commit-pinned Actions and Dependabot: native tests on
  Linux x64/ARM64, macOS Intel and Windows; `govulncheck`; live Docker gates and
  GitHub Action checks on Linux x64 and ARM64; cross-verification of signed
  bundles and tamper checks; six-target release archives with checksums; a
  manual release workflow; and a nightly Apple silicon test workflow.
- Fuzz targets for strict policy parsing and report ingestion, with seed
  corpora run as part of `go test`.

### Security

- Containers never receive host environment variables, credentials or the
  Docker socket. Neither the report nor a recipe can invoke a host shell.
- Symlinks that are absolute, escape the repository, loop or exceed link
  limits are rejected. Windows hosts refuse commits containing symlinks.
- Logs and error messages redact common secret formats; redaction is best
  effort and bundles remain sensitive.
- Report text rendered into Markdown summaries is written as inert code, and
  report text in CLI diagnostics cannot act as a GitHub Actions workflow
  command.
- Network access is off by default for verification, image pulls are explicit,
  build steps have no network unless allowed, and there is no telemetry.

### Known limitations

- Docker with Linux containers is the only supported runtime. Live checks cover
  Linux x64 and ARM64; macOS and Windows CI cover unit tests, cross-compiled
  packages and non-Docker CLI checks.
- The `docker_rootless`, `gvisor` and custom-runtime isolation profiles are
  tested only against a simulated Docker CLI in CI, not live.
- Docker is not a hard boundary against a targeted kernel or container escape.
- Log redaction is best effort. Unknown, encoded or split secrets may remain.
- The core verdict uses exit codes only and does not scrape output for proof.
- Image provenance, SBOM checks, Sigstore signing, hosted multi-tenancy and
  live-target exploitation are not included.
