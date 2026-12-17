# Report formats and synthetic fixtures

ProofGate reads a **report file** and normalizes it into:

- a **claim** (summary, source channel, optional report URL);
- a **subject** (repository identifier, base commit, optional patched commit and
  digest-pinned base image);
- a **recipe** (argv command, run count, working directory and expected exit
  codes);
- a SHA-256 of the raw report bytes.

Report text is untrusted data. ProofGate validates it structurally, never
fetches a report URL, never executes its text and never passes it to a language
model. Files are limited to 4 MiB, must be valid UTF-8 without NUL bytes, and
must contain exactly one report. Unknown metadata fields, duplicate JSON keys
and invalid values are rejected. Content problems exit `3` (`needs_information`)
and no bundle is written.

The four fixtures in this directory describe the same fictional
`checkout-api` report. They contain no real vulnerability, product, person or
credential. Their commits and URLs are placeholders: the commits will not
resolve in a real git repository, so these files are for ingestion examples and
tests, not for `proofgate verify --repo`.

## Shared metadata

Markdown and exported GitHub payloads carry a fenced metadata block whose info
string is exactly `proofgate` (three or more backticks or tildes; read the
opening fence's info string case-sensitively). The block may contain YAML or
JSON with this shape:

```yaml
claim:
  summary: A one-line or multi-line claim. Optional where a heading or payload
    title can supply it.
  source: github_advisory
  report_url: https://example.invalid/report/1
subject:
  repo: example.invalid/example/checkout-api
  base_commit: 4f3c2b1a9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a    # 7-64 lowercase hex
  head_commit: 9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b   # optional candidate patch
  base_image: ghcr.io/example/checkout-api@sha256:246002ea8ce703c3ff5761e64b4483c5cf4b2a012e300dfef7576b01165cbaa6
recipe:
  type: shell
  command: ["sh", "./repro/run.sh"]
  runs_per_phase: 3
  working_dir: /workspace
  expected_before_exit_code: 1
  expected_after_exit_code: 0
```

### Field rules

| Field | Required | Notes |
|---|---|---|
| `report_version` | no | If present it must be `1`. |
| `claim.summary` | yes* | *May fall back to a Markdown H1, GitHub issue title or advisory summary where available. |
| `claim.source` | no | `github_advisory`, `issue`, `bug_bounty`, `scanner`, `api` or `manual`. Defaults to `manual`, or to the payload kind for GitHub issues/advisories. |
| `claim.report_url` | no | Absolute `http`/`https` URL with a host and no embedded credentials. Recorded only; never fetched. |
| `subject.repo` | yes** | **May fall back to repository fields in a GitHub payload. A non-empty identifier such as `github.com/owner/repo`; not a local path. |
| `subject.base_commit` | yes | 7-64 lowercase hexadecimal characters. ProofGate resolves it to the full object ID in `--repo`. |
| `subject.head_commit` | no | Candidate patched commit, same format. Its presence enables the `after` phase; `patch-check` requires it. |
| `subject.base_image` | no | Digest-pinned image: `repository@sha256:<64 lowercase hex>` or a local `sha256:<64 hex>` image ID. Tags and other digests are rejected. Ignored unless the operator passes `--use-report-image`, because the report is untrusted; then the image must already exist locally (it is never pulled) and the bundle records a limitation. Normally the operator chooses the image with `--image` or a build source (`--dockerfile`/`--compose-file`/`--devcontainer`). |
| `recipe` | yes* | *Required by default. With the explicit `proofgate verify --assist` opt-in plus allowlist policy and BYO model endpoint/key, a report may omit `recipe` so the assistant can propose one; claim and subject remain mandatory and any present recipe must be valid. |
| `recipe.type` | yes | `shell`, `go_test` or `command`. |
| `recipe.command` | shell/command: yes | Non-empty array of non-empty argv strings, no NUL bytes. The array is executed directly inside the container, never through a host shell. Use `["sh", "-c", "..."]` for shell syntax. `go_test` defaults to `["go", "test", "./..."]`. |
| `recipe.runs_per_phase` | no | 1-50, default 3. CLI `--runs` overrides it; otherwise config `runs_per_phase` is the default when omitted. |
| `recipe.working_dir` | no | Clean absolute POSIX path, default `/workspace`. |
| `recipe.expected_before_exit_code` | no | Integer 0-255, default 1. Exit code that is the claimed vulnerable signal in the before phase. |
| `recipe.expected_after_exit_code` | no | Integer 0-255, default 0. Exit code expected after a patch. Must differ from the before code. |

The default `expected_before_exit_code: 1` / `expected_after_exit_code: 0`
models a failing-before/passing-after test. This slice uses **exit codes** as
the vulnerable signal; it does not scrape free-form output for exploit proof.
An exit code matching neither expectation is an `error` run, not a signal.

## 1. Normalized JSON (`report.json`)

A JSON object with top-level `report_version`, `claim`, `subject` and `recipe`.
Every metadata field is strict: unknown fields are rejected at every level.

## 2. Markdown (`report.md`)

An optional H1 plus exactly one fenced `proofgate` metadata block (YAML or
JSON). The first ATX H1 outside fenced code can supply a missing
`claim.summary`. Other fenced code blocks are ignored and may contain anything.

## 3. Exported GitHub issue (`github-issue.json`)

An exported REST issue object or a webhook envelope with an `issue` object.
ProofGate never uses the GitHub API; save the payload to a file and pass it to
`--report`. Metadata must be in exactly one `proofgate` block in `body`.

Fallbacks used only when the metadata block leaves the value out:

| Value | Fallback |
|---|---|
| `claim.source` | `issue` |
| `claim.summary` | issue `title`, then first H1 of the body |
| `claim.report_url` | `html_url`, then `url` |
| `subject.repo` | `repository.html_url`, `repository.full_name` (as `github.com/...`), `repository_url`, issue `html_url`, issue `url` |

Unknown outer payload fields are ignored. Unknown metadata fields remain errors.

## 4. Exported GitHub advisory (`github-advisory.json`)

A flat exported GitHub advisory object (`ghsa_id`, `summary`, `description`,
`html_url`, `repository`, …). Metadata must be in exactly one `proofgate` block
in `description`. No GitHub API call is made.

Fallbacks:

| Value | Fallback |
|---|---|
| `claim.source` | `github_advisory` |
| `claim.summary` | advisory `summary`, then first H1 of the description |
| `claim.report_url` | `html_url`, then `url` |
| `subject.repo` | `repository.html_url`, `repository.full_name` (as `github.com/...`), `source_code_location`, `html_url`, `url` |

## Equivalence of the fixtures

[`report.json`](report.json), [`report.md`](report.md),
[`github-issue.json`](github-issue.json) and
[`github-advisory.json`](github-advisory.json) normalize to the same claim
(except for the raw-bytes `report_sha256`), subject and recipe. The recipe in
three of them omits optional values and relies on defaults; the normalized
recipe is identical. Ingest tests assert this equivalence.

To verify a **real** report you also need a local git repository containing the
claimed commits and either a locally available digest-pinned container image or
an operator-supplied Dockerfile/Compose/devcontainer build definition. See
[the quickstart](../../docs/quickstart.md) and the synthetic sealed bundle in
[`examples/`](../README.md).
