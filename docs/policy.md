# Policy gate and reporter follow-up (PG-202)

ProofGate's policy gate maps a verification verdict to one routing action. It
is declarative YAML, deterministic, fail-closed and deliberately
non-accusatory. The defaults live in [`examples/policy.yml`](../examples/policy.yml)
and are compiled into `proofgate policy` as `policy.Default()`.

## Routing model

Every known verdict must be routed explicitly to exactly one of:

| Action | Meaning |
|---|---|
| `triage` | The report may enter human triage. Apply the configured triage labels. |
| `follow_up` | Apply follow-up labels and post a factual evidence request. A non-empty message is required. |
| `manual_review` | Apply manual-review labels; do not send a reporter follow-up automatically. |

The built-in policy routes:

| Verdict | Action | Labels | Message |
|---|---|---|---|
| `reproduced` | `triage` | `proofgate:triaged` | — |
| `needs_information` | `follow_up` | `proofgate:needs-evidence` | Missing-evidence request |
| `not_reproduced` | `follow_up` | `proofgate:needs-evidence` | Request for a better reproducer, with explicit “does not mean the report is false” scope |
| `inconclusive` | `manual_review` | `proofgate:inconclusive` | — |

No policy closes reports, publicly accuses a reporter or uses “false” as a
verdict. The follow-up wording asks for minimal evidence and states what the
verdict does *not* establish.

## YAML format

```yaml
version: 1

labels:
  triage: [proofgate:triaged]
  follow_up: [proofgate:needs-evidence]
  manual_review: [proofgate:inconclusive]

rules:
  reproduced:
    action: triage
  needs_information:
    action: follow_up
    message: |
      ProofGate could not verify this report yet because required information
      was missing. This is not a finding that the report is false.

      Please add a minimal runnable reproducer, the affected commits and the
      digest-pinned image.
  not_reproduced:
    action: follow_up
    message: |
      ProofGate did not observe the claimed signal under the recorded
      conditions. This does not mean the report is false.
  inconclusive:
    action: manual_review
```

Validation rules:

- `version` must be `1`.
- `labels` may contain only `triage`, `follow_up` and `manual_review`; each is a
  list of non-empty labels (max 50 characters, no newlines/control characters)
  with no duplicates across actions.
- `rules` must contain all four known verdicts. Unknown verdict keys, unknown
  actions, missing rules and unknown top-level fields are errors.
- A verdict that routes to an action must have at least one label configured
  for that action. `follow_up` requires a non-empty `message`; messages are not
  accepted on other actions.
- Unknown verdicts at evaluation time and invalid/tampered bundles fail closed:
  no triage label, follow-up or comment is produced. There is no
  default-to-triage fallback.
- Empty input, malformed YAML and multiple YAML documents are rejected.

## CLI

Validate a policy (or the built-in default):

```sh
proofgate policy validate --policy examples/policy.yml
proofgate policy validate
```

Evaluate a bundle or a preflight `needs_information` verdict:

```sh
proofgate policy evaluate --policy examples/policy.yml --bundle out/bundle.json
proofgate policy evaluate --policy examples/policy.yml --bundle out/bundle.json --format json
proofgate policy evaluate --policy examples/policy.yml --verdict needs_information --format json
```

`--verdict` without a bundle is allowed **only** for `needs_information`, the
exit-3 preflight case. All other verdicts require a bundle. Policy evaluation
checks the bundle schema and `bundle_id`; it does not verify a signature
(Ed25519 or hybrid) — use
`proofgate bundle verify --bundle ... --public-key ...` for that check. The JSON output is:

```json
{
  "verdict": "needs_information",
  "action": "follow_up",
  "labels": ["proofgate:needs-evidence"],
  "message": "ProofGate could not verify ..."
}
```

Exit status is `0` when a policy and the input were valid and a decision was
produced; the action itself does not change the exit code. `1` covers invalid
policy, invalid/tampered bundle, unknown verdict or usage errors. Policy
evaluation has no network access and no telemetry.

## GitHub Action

Supplying `policy: path/to/policy.yml` to [the action](../action.yml) is
explicit opt-in routing on the issue or PR:

1. Evaluate the bundle verdict, or `needs_information` when preflight exited 3
   with no bundle.
2. Apply the policy's labels to the issue/PR.
3. For `follow_up`, post the policy message as a comment.
4. Expose `policy-action`, `policy-labels` and `policy-comment-posted` outputs.

Policy routing requires an issue/PR number (from a label event, or
`issue-number`) and `issues: write`; referenced labels must already exist in
the repository. A policy-handled `needs_information` result finishes the action
successfully even though no bundle/artifact exists. Build/operational errors
(exit 1) are never policy-routed. `comment: true` remains a separate opt-in for
posting `bundle.md`; policy follow-up is controlled by the policy decision.

[`.github/workflows/proofgate-policy-demo.yml`](../.github/workflows/proofgate-policy-demo.yml)
is the runnable example. Live evidence is recorded in
[github-action.md](github-action.md#live-policy-routing-evidence-pg-202):

- reproduced issue → `proofgate:triaged`, no new comment;
- missing-evidence issue → `needs_information`, no bundle/artifact,
  `proofgate:needs-evidence` plus the opt-in follow-up comment.

## Limits and non-goals

- The policy gate routes on verdict (and preflight `needs_information`); it
  does not replace human triage or inspect exploitability.
- It does not close issues, modify milestones/state, or publicly accuse a
  reporter. A failed patch-check is shown in `bundle.json`, not used to
  auto-close or downgrade the `reproduced` verdict.
- Label existence, repository permissions and comment rate limits are delegated
  to GitHub; failures are surfaced as job errors rather than silently ignored.
- This is not a server-side policy engine or a multi-tenant API.
