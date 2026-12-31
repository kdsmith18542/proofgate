# Report formats

ProofGate accepts four report formats. The files in this directory describe the same fictional report in each one.

| Format | Example | Location of the metadata |
|---|---|---|
| JSON | [`report.json`](report.json) | The whole file |
| Markdown | [`report.md`](report.md) | A `proofgate` code block |
| Exported GitHub issue | [`github-issue.json`](github-issue.json) | A `proofgate` code block in `body` |
| Exported GitHub advisory | [`github-advisory.json`](github-advisory.json) | A `proofgate` code block in `description` |

A report must be valid UTF-8 and no larger than 4 MiB. Unknown metadata fields and duplicate JSON keys are rejected. ProofGate never fetches URLs from a report.

## Metadata

Markdown and GitHub reports need exactly one fenced code block marked `proofgate`, containing YAML or JSON:

```yaml
claim:
  summary: Oversized coupon codes cause a panic.
  source: github_advisory
  report_url: https://example.invalid/report/1
subject:
  repo: example.invalid/example/checkout-api
  base_commit: 4f3c2b1a9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a
  head_commit: 9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b
recipe:
  type: shell
  command: ["sh", "./repro/run.sh"]
```

JSON reports use the same fields at the top level.

## Fields

| Field | Required | Description |
|---|---|---|
| `report_version` | No | Must be `1` if present |
| `claim.summary` | Yes, or a [fallback](#fallbacks) | What the report claims |
| `claim.source` | No | `github_advisory`, `issue`, `bug_bounty`, `scanner`, `api` or `manual`. Defaults to `manual`, or the payload type for GitHub exports. |
| `claim.report_url` | No | HTTP or HTTPS URL without credentials; recorded only |
| `subject.repo` | Yes, or a [fallback](#fallbacks) | Repository identifier, such as `github.com/owner/repo` |
| `subject.base_commit` | Yes | Vulnerable commit, 7 to 64 lowercase hex characters |
| `subject.head_commit` | For `patch-check` | Patched commit |
| `subject.base_image` | No | Digest-pinned image; ignored unless the operator passes `--use-report-image` |
| `recipe` | Yes, unless `--assist` is used | How to reproduce the claim |
| `recipe.type` | Yes | `shell`, `go_test` or `command` |
| `recipe.command` | For `shell` and `command` | Argument array. For shell syntax, use `["sh", "-c", "..."]`. `go_test` defaults to `["go", "test", "./..."]`. |
| `recipe.runs_per_phase` | No | 1 to 50; defaults to the configured value, 3 |
| `recipe.working_dir` | No | Absolute path; default `/workspace` |
| `recipe.expected_before_exit_code` | No | Exit code that shows the vulnerability; default `1` |
| `recipe.expected_after_exit_code` | No | Exit code when it is absent; default `0` |

The two expected exit codes must differ. Any other exit code counts as an error.

## Fallbacks

These values are used when the metadata block omits a field. The first one present applies.

| Field | Markdown | GitHub issue | GitHub advisory |
|---|---|---|---|
| `claim.summary` | First H1 | `title`, first H1 in the body | `summary`, first H1 in the description |
| `claim.report_url` | None | `html_url`, `url` | `html_url`, `url` |
| `subject.repo` | None | `repository.html_url`, `repository.full_name`, `repository_url`, `html_url`, `url` | `repository.html_url`, `repository.full_name`, `source_code_location`, `html_url`, `url` |

An exported issue can be the issue object itself or a webhook payload that contains one.
