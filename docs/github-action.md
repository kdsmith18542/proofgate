# GitHub Action

The root [`action.yml`](../action.yml) is a composite GitHub Action that runs
`proofgate verify`, uploads the complete evidence directory as an artifact, and
optionally routes the issue through a declarative policy (labels and a
non-accusatory follow-up) and/or posts the rendered `bundle.md` as an issue or
pull-request comment. **Bundle commenting is off by default; policy routing is
opt-in by supplying `policy`.**

This is the PG-107 implementation. It is demonstrated live by
[`.github/workflows/proofgate-demo.yml`](../.github/workflows/proofgate-demo.yml)
on the private repository: a manually dispatched run verifies an issue payload
with no comment, then labeling the issue `proofgate:verify` runs the action
again, uploads the artifact and posts the opt-in comment.

## Requirements

- A **Linux runner** with Docker (for example `ubuntu-latest`); Docker is the
  sandbox, so the action never executes a reproducer on the runner host.
- The workflow must check out the target repository with enough history for the
  claimed `base_commit`/`head_commit` (use `fetch-depth: 0`).
- Choose the sandbox image with the `image` input. The report's
  `subject.base_image` (including one taken from an issue body with
  `event-issue: true`) is ignored unless you set `use-report-image: true`;
  that image must already be on the runner, is never pulled, and the bundle
  records a limitation. Don't enable it for reports anyone can file.
- The image must already exist on the runner unless you explicitly opt in to
  `pull: true` (needs `image` as digest-pinned `repo@sha256:...`) or supply one operator-
  supplied build source: `dockerfile` (+ optional `build-context`),
  `compose-file` (+ `compose-service` when needed) or `devcontainer`. The action
  never pulls implicitly. Builds run with network disabled for `RUN` steps by
  default (`allow-build-network: true` is an explicit opt-in), record the
  resulting local image ID in `subject.base_image_digest`, and store bounded,
  redacted output as `logs/build.log`. Build definitions execute on the Docker
  builder, so review them and never put secrets in the build context.
- Optional stronger isolation: `isolation` accepts `docker` (default),
  `docker_rootless` (daemon must report `name=rootless` in SecurityOptions),
  `gvisor` (daemon must register `runsc`) or `other` with
  `container-runtime` naming a registered runtime such as `kata-runtime`.
  Preflights check the daemon before running and fail with exit 1 and no
  artifact/bundle if the runtime/rootless state is missing or unverifiable (no
  fallback to runc/rootful). Verification and assistant sandbox containers use
  `--runtime=...` where applicable, and image builds remain on the Docker
  builder. ProofGate does not install runtimes or attest their implementation.
- Optional agent-assisted completion is off by default and requires explicit
  `assist: true` plus `assist-policy` (strict source/repository allowlist),
  `assist-endpoint`, `assist-model` and `assist-key-file`. Write the API key
  from a repository secret to a mode-0600 file in a previous step; it is never
  logged, bundled or passed to the sandbox. The action requires `https` (or
  loopback `http`) endpoints with no redirects; report text/redacted output is
  sent only to that operator-chosen endpoint, and all proposed commands run in
  the hardened sandbox with network disabled.
- `jq`, `gh` and `bash` are available on GitHub-hosted Ubuntu runners. The
  action builds its own `proofgate` binary from the action repository with
  Go 1.27.x.
- Permissions: `contents: read`; add `issues: write` for issue comments (or
  `pull-requests: write` for PR comments), fetching an event issue, and applying
  policy labels/follow-ups. Labels referenced by a policy must already exist in
  the repository (or be created by a setup step). If you enable signing, the
  private key must be available to the job (normally a secret written to a file)
  and must never be printed or committed.

While this repository is private, only workflows with access to it can
reference the action. Public use requires making the repository public or
otherwise granting access.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `report` | `''` | Path to a report file (normalized JSON, Markdown with a `proofgate` block, or exported GitHub payload). Leave empty when `event-issue` is `true`. |
| `event-issue` | `'false'` | Fetch the triggering issue/PR with `gh api` and use that payload as the report. Requires an issue/PR number. |
| `repo` | `'.'` | Local git repository containing the claimed commits. |
| `image` | `''` | Digest-pinned image override. The image must already exist locally unless `pull` is `true` or a build source is supplied. |
| `pull` | `'false'` | Explicitly pull the digest-pinned `repo@sha256:...` image before running (never implicit). |
| `dockerfile` | `''` | Build the sandbox image from this Dockerfile path. |
| `build-context` | `''` | Build context for `dockerfile`; defaults to the Dockerfile's directory. |
| `compose-file` | `''` | Compose YAML file; use the selected service's digest-pinned `image` or strict `build` (`context`, `dockerfile`, `target`). Runtime Compose settings are ignored. |
| `compose-service` | `''` | Service name when `compose-file` defines multiple services. |
| `devcontainer` | `''` | devcontainer.json file or directory (strict subset: `image`, `build {dockerfile, context, target}` or single `dockerComposeFile` + `service`). |
| `allow-build-network` | `'false'` | Allow network access for Dockerfile `RUN` steps during an explicit build. Verification containers always run with network disabled. |
| `isolation` | `''` | Container isolation profile: `docker` (default), `docker_rootless`, `gvisor` (requires Docker `runsc`) or `other` (requires `container-runtime`); fails closed if unavailable/unverifiable. |
| `container-runtime` | `''` | Docker runtime name for `isolation: other` (e.g. `kata-runtime`). Must be registered with the daemon; no runtime attestation. |
| `assist` | `'false'` | Opt in to agent-assisted completion when the report omits its recipe. Reports with a recipe skip the model. Requires the four `assist-*` inputs below. |
| `assist-policy` | `''` | Strict YAML allowlist policy path (see [examples/assist-policy.yml](../examples/assist-policy.yml)); source and exact repository must match. |
| `assist-endpoint` | `''` | OpenAI-compatible chat-completions endpoint URL; HTTPS or loopback HTTP only, redirects/proxies refused. |
| `assist-model` | `''` | Model name for the assistant endpoint. |
| `assist-key-file` | `''` | File containing the operator-supplied model API key (create from a secret; never log it). |
| `assist-log` | `''` | Optional standalone redacted assistant action log path; also included as `logs/assist.log` in the bundle. |
| `config` | `''` | Optional `proofgate.yml` path. |
| `runs` | `''` | Optional `runs_per_phase` override (1–50). |
| `sign-key` | `''` | Optional signing private-key PEM path: Ed25519, or a hybrid Ed25519 + ML-DSA-65 key from `proofgate keygen --scheme hybrid`. The action's consistency step runs `bundle verify` without `--public-key`; to authenticate a signature, verify the artifact with the trusted public key separately (see [signatures.md](signatures.md)). |
| `issue-number` | `''` | Issue/PR number for `event-issue` or `comment` when the event does not already carry one (for example manual dispatch). |
| `comment` | `'false'` | Post `bundle.md` as an issue/PR comment. **Off by default.** |
| `github-token` | `github.token` | Token used only for issue fetch/comment. Grant only the permissions needed. |
| `output-dir` | `'proofgate-evidence'` | Directory for `bundle.json`, `bundle.md` and `logs/`; relative paths are under the workspace. |
| `artifact-name` | `'proofgate-evidence'` | Uploaded artifact name. Override when one workflow runs multiple verifications. |
| `retention-days` | `'7'` | Artifact retention in days. |
| `fail-on-not-reproduced` | `'false'` | When `true`, fail the action on `not_reproduced`. |
| `policy` | `''` | Optional YAML policy path. Supplying it is explicit opt-in routing: apply policy labels and, for `follow_up`, post the policy message. Requires an issue/PR number. See [policy.md](policy.md). |

For an issue label event, `event-issue: true` reads the issue payload, including
its title/body/URL, and expects a `proofgate` metadata block in the issue body
(see [report formats](../examples/reports/README.md)). The ProofGate action
never posts `bundle.md` unless `comment` is `true`. Supplying `policy` is a
separate, explicit opt-in: it applies policy labels and, when the policy action
is `follow_up`, posts the policy's follow-up message. Both comments can be
enabled at once (one `bundle.md`, one policy follow-up).

## Outputs

| Output | Meaning |
|---|---|
| `verdict` | `reproduced`, `not_reproduced`, `needs_information` or `inconclusive` |
| `exit-code` | CLI exit code: 0 reproduced, 2 not_reproduced, 3 needs_information, 4 inconclusive, 1 operational error |
| `bundle-path` | Absolute path to `bundle.json` when a bundle exists |
| `summary-path` | Absolute path to `bundle.md` when a bundle exists |
| `artifact-url` | URL of the uploaded evidence artifact |
| `comment-posted` | `'true'` only when the opt-in comment was posted |
| `policy-action` | `triage`, `follow_up` or `manual_review` when a policy was evaluated |
| `policy-labels` | JSON array of labels selected by the policy |
| `policy-comment-posted` | `'true'` only when the policy follow-up was posted |

## Result semantics

The action separates “verification ran and produced evidence” from policy:

- Exit 0 (`reproduced`), 2 (`not_reproduced`) and 4 (`inconclusive`) all produce
  a bundle, upload the artifact and succeed by default. Use the `verdict` /
  `exit-code` outputs or `fail-on-not-reproduced: true` for stricter gating.
- Exit 3 (`needs_information`, including malformed/unsupported image build
  definitions and assistant stop/no recipe) and exit 1 (operational error,
  including pull/build failures and model transport failures) produce no
  bundle; the standalone assistant `assist.log` is still written when assistant
  completion ran;
  without policy routing the action fails so the missing evidence is visible.
  The `verdict` output is still `needs_information` for exit 3, and `policy`
  routing (when supplied and an issue number is present) applies the
  `needs_information` rule and follow-up message, then finishes successfully
  without an artifact. Exit 1 is never policy-routed.
- `not_reproduced` is **not** “false” and never triggers auto-closing or public
  accusation. The bundle and comment carry the scope limitations.
- Artifact upload and the optional comment happen only after the bundle passes
  schema/bundle-ID consistency verification.
- A `not_reproduced` or `inconclusive` verdict does not mark a patch as passed.
  Patch state is in `bundle.json` (`patch_check.passed`).

## Policy routing

Supplying `policy: path/to/policy.yml` enables the P1 policy gate on the
resulting issue/PR. The policy maps every verdict to `triage`, `follow_up` or
`manual_review`, with labels and a non-accusatory follow-up message for
`follow_up`. Unknown fields/verdicts/actions fail closed; evaluation of an
unrecognized verdict or an invalid/tampered bundle fails the action before any
labels or comments are applied.

Typical outcomes with [examples/policy.yml](../examples/policy.yml):

| Verdict | Policy action | Labels | Policy comment |
|---|---|---|---|
| `reproduced` | `triage` | `proofgate:triaged` | none |
| `needs_information` | `follow_up` | `proofgate:needs-evidence` | evidence request |
| `not_reproduced` | `follow_up` | `proofgate:needs-evidence` | evidence request (with scope disclaimer) |
| `inconclusive` | `manual_review` | `proofgate:inconclusive` | none |

The policy CLI (`proofgate policy validate|evaluate`) can be used separately
without GitHub; see [policy.md](policy.md). A policy never closes reports,
never calls a report false, and never auto-accuses a reporter.

## Caller workflow: label or manual dispatch

```yaml
name: ProofGate verify

on:
  issues:
    types: [labeled]
  workflow_dispatch:
    inputs:
      report:
        description: Path to a report file
        required: false
        type: string
        default: ''
      issue-number:
        description: Issue/PR number for event-issue or comment
        required: false
        type: string
        default: ''
      event-issue:
        description: Use the issue/PR payload as the report
        required: false
        type: boolean
        default: false
      comment:
        description: Post the bundle summary as a comment
        required: false
        type: boolean
        default: false

permissions:
  contents: read
  issues: write          # needed to fetch the issue and post the opt-in comment

jobs:
  proofgate:
    if: >-
      github.event_name == 'workflow_dispatch' ||
      github.event.label.name == 'proofgate:verify'
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - name: Pull the pinned image (operator network action; ProofGate never pulls implicitly)
        run: docker pull ghcr.io/example/your-image@sha256:<64 hex>
      - uses: kdsmith18542/proofgate@main
        with:
          report: ${{ inputs.report }}
          repo: .
          image: ghcr.io/example/your-image@sha256:<64 hex>
          event-issue: ${{ github.event_name == 'issues' || inputs.event-issue }}
          issue-number: ${{ inputs.issue-number }}
          comment: ${{ github.event_name == 'issues' || inputs.comment }}
```

Alternatively, drop the explicit pull step and pass `pull: true` with the same
digest-pinned image, or replace `image` with one build source:

```yaml
        with:
          report: reports/report.json
          repo: .
          dockerfile: containers/Dockerfile
          build-context: .
          # or compose-file: compose.yml, compose-service: sandbox
          # or devcontainer: .devcontainer/devcontainer.json
```

The label-trigger branch uses the issue body as the report; the issue must
contain the `proofgate` metadata block. The manual-dispatch branch can pass a
checked-out `report` path, or `issue-number` plus `event-issue: true`.
`comment` is explicitly opt-in: the label branch above enables it for the demo
only; manual dispatch defaults it off.

## Live demo workflow

[`.github/workflows/proofgate-demo.yml`](../.github/workflows/proofgate-demo.yml)
is a runnable caller for this repository:

- On manual dispatch it can verify a report path, or (as exercised) an existing
  issue by number with `event-issue: true`; `comment` defaults to `false`.
- Labeling an issue `proofgate:verify` triggers the same job with
  `event-issue: true` and the opt-in comment enabled.
- It pulls `public.ecr.aws/docker/library/alpine:3.20` (the official Docker Hub
  Alpine image mirrored on public ECR), pins the resulting digest, checks out
  full history, and runs the local `./` action. A demo issue body chooses a base
  commit that lacks `action.yml` and a head commit that contains it, so the
  recipe fails-before/passes-after.

Do not reuse the demo issue as a real vulnerability report: it is synthetic and
the recipe only checks for the presence of an action file.

## Live verification evidence (2026-12-16)

- Synthetic demo issue: [#1](https://github.com/kdsmith18542/proofgate/issues/1).
  Its body contains the `proofgate` metadata block with `base_commit` lacking
  `action.yml` and `head_commit` containing it.
- **Manual dispatch, comment off (default):** run
  [`49727599037`](https://github.com/kdsmith18542/proofgate/actions/runs/49727599037)
  succeeded with `verdict=reproduced`, `exit-code=0`, `comment-posted=` (empty)
  and uploaded artifact `proofgate-demo-49727599037-1`. Issue comments were
  still **0** after this run.
- **Label trigger, opt-in comment:** adding label `proofgate:verify` triggered
  run [`49727736768`](https://github.com/kdsmith18542/proofgate/actions/runs/49727736768),
  which succeeded with `verdict=reproduced`, `comment-posted=true`, artifact
  `proofgate-demo-49727736768-1`, and posted
  [comment 7760509198](https://github.com/kdsmith18542/proofgate/issues/1#issuecomment-7760509198)
  containing the rendered bundle summary and limitations.
- The label-run artifact was downloaded and verified locally with
  `proofgate bundle verify`: schema valid, `bundle_id` matches, verdict
  `reproduced`, `patch_check.passed=true`, 4 runs, matching log artifacts.
- CI run [`49727547419`](https://github.com/kdsmith18542/proofgate/actions/runs/49727547419)
  passed after the action/workflow commit.
- After the history/Go 1.26 changes, manual dispatch run
  [`49730497614`](https://github.com/kdsmith18542/proofgate/actions/runs/49730497614)
  re-validated the demo action: `verdict=reproduced`, artifact uploaded,
  `comment-posted=` empty, comments remained at 1.

The action code and demo workflow are part of this repository's history; later
documentation commits do not change the observed runs.

## Live policy-routing evidence (PG-202)

Policy routing was exercised with
[`.github/workflows/proofgate-policy-demo.yml`](../.github/workflows/proofgate-policy-demo.yml)
and [examples/policy.yml](../examples/policy.yml):

- **Reproduced report:** issue #1, label `proofgate:policy-check` triggered run
  [`49729179799`](https://github.com/kdsmith18542/proofgate/actions/runs/49729179799).
  It evaluated `verdict=reproduced` with `action=triage`, `labels=["proofgate:triaged"]`,
  uploaded the artifact, applied `proofgate:triaged`, and did not post a policy
  follow-up or new comment.
- **Missing evidence:** synthetic issue #2 has no recipe, so verification
  returned exit 3 and produced no bundle. Label trigger run
  [`49729183838`](https://github.com/kdsmith18542/proofgate/actions/runs/49729183838)
  evaluated `needs_information` with `action=follow_up`, applied
  `proofgate:needs-evidence`, posted non-accusatory
  [comment 7760709847](https://github.com/kdsmith18542/proofgate/issues/2#issuecomment-7760709847),
  uploaded **no** artifact, and completed successfully because policy handled
  the result.
- **CI:** run [`49729142297`](https://github.com/kdsmith18542/proofgate/actions/runs/49729142297)
  passed Go checks and live Docker checks for the policy commit.
