# GitHub Action

The composite action in [`action.yml`](../action.yml) runs `proofgate verify`, uploads the evidence bundle as an artifact and can comment on or label the issue. Comments and policy routing are off by default.

## Requirements

- A Linux runner with Docker, `jq`, `gh` and `bash`, such as `ubuntu-latest`.
- A checkout that includes the commits named in the report. Use `fetch-depth: 0`.
- A digest-pinned sandbox image on the runner, `pull: true`, or a build source.
- `contents: read` permission. Add `issues: write` to use issue payloads, comments or policy routing.

## Example

This workflow verifies an issue when a maintainer adds the `proofgate:verify` label. The issue body must contain a [`proofgate` metadata block](../examples/reports/README.md#metadata).

```yaml
name: ProofGate

on:
  issues:
    types: [labeled]

permissions:
  contents: read
  issues: write

jobs:
  verify:
    if: github.event.label.name == 'proofgate:verify'
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: kdsmith18542/proofgate@main
        with:
          event-issue: true
          image: ghcr.io/example/your-image@sha256:<digest>
          pull: true
          comment: true
```

No release has been tagged. Replace `@main` with a full commit SHA to pin the action.

This repository includes two complete workflows: [verification](../.github/workflows/proofgate-demo.yml) and [policy routing](../.github/workflows/proofgate-policy-demo.yml).

## Inputs

### Report

| Input | Default | Description |
|---|---|---|
| `report` | | Path to a report file |
| `event-issue` | `false` | Use the issue or pull request payload as the report |
| `issue-number` | | Issue or pull request number, when the event does not provide one |
| `repo` | `.` | Repository containing the reported commits |

### Sandbox image

See [sandbox images](architecture.md#sandbox-images) for the accepted definitions.

| Input | Default | Description |
|---|---|---|
| `image` | | Digest-pinned image |
| `pull` | `false` | Pull `image` before running |
| `use-report-image` | `false` | Use the image named in the report. Do not enable this for reports that anyone can file. |
| `dockerfile`, `build-context` | | Build from a Dockerfile |
| `compose-file`, `compose-service` | | Use a Compose service |
| `devcontainer` | | Use a `devcontainer.json` |
| `allow-build-network` | `false` | Give build steps network access |

### Execution

| Input | Default | Description |
|---|---|---|
| `runs` | | Runs per phase, 1 to 50 |
| `config` | | Path to `proofgate.yml` |
| `isolation` | | [Isolation profile](architecture.md#isolation-profiles) |
| `container-runtime` | | Runtime name for `isolation: other` |
| `sign-key` | | Path to a signing private key |

### Output

| Input | Default | Description |
|---|---|---|
| `comment` | `false` | Post `bundle.md` as a comment |
| `policy` | | Policy file; enables [policy routing](#policy-routing) |
| `fail-on-not-reproduced` | `false` | Fail the job on `not_reproduced` |
| `output-dir` | `proofgate-evidence` | Bundle directory |
| `artifact-name` | `proofgate-evidence` | Artifact name; must be unique within a workflow run |
| `retention-days` | `7` | Artifact retention |
| `github-token` | `github.token` | Token for reading the issue, commenting and labeling |

### Assisted completion

| Input | Default | Description |
|---|---|---|
| `assist` | `false` | Ask a model for a recipe when the report has none |
| `assist-policy`, `assist-endpoint`, `assist-model`, `assist-key-file` | | Required with `assist`; see [assisted completion](architecture.md#assisted-completion) |
| `assist-log` | | Path for the assistant log |

Write keys from repository secrets to files in an earlier step.

## Outputs

| Output | Description |
|---|---|
| `verdict` | The verdict, or empty after an operational error |
| `exit-code` | [ProofGate exit code](../README.md#verdicts-and-exit-codes) |
| `bundle-path`, `summary-path` | Paths to `bundle.json` and `bundle.md` |
| `artifact-url` | URL of the uploaded artifact |
| `comment-posted` | `true` if the summary was posted |
| `policy-action`, `policy-labels` | The policy decision |
| `policy-comment-posted` | `true` if a follow-up message was posted |

## Job result

| Verdict | Job result |
|---|---|
| `reproduced`, `inconclusive` | Succeeds and uploads the bundle |
| `not_reproduced` | Succeeds, unless `fail-on-not-reproduced` is set |
| `needs_information` | Fails, unless a policy handles it; no bundle |
| Operational error | Fails; no bundle |

Posted summaries show mentions, links and issue references from the report as code, so they notify nobody and cannot be clicked.

The action checks the bundle's consistency but not its signature. To confirm who signed it, download the artifact and run [`bundle verify --public-key`](signatures.md#signing-and-verifying).

## Policy routing

With `policy` set, the action applies the labels for the verdict and posts the follow-up message if the policy has one. It needs an issue or pull request number, and the labels must already exist. An invalid policy or bundle fails the job before anything is labeled or posted. See [policy routing](policy.md).
