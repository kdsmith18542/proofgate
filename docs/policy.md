# Policy routing

A policy maps each verdict to one action: labels to apply and, optionally, a message asking the reporter for more evidence. Policies never close a report or call it false.

## Actions

| Action | Effect |
|---|---|
| `triage` | Apply the triage labels |
| `follow_up` | Apply the follow-up labels and post a message |
| `manual_review` | Apply the manual-review labels without posting |

The built-in policy, also available as [`examples/policy.yml`](../examples/policy.yml), routes verdicts as follows:

| Verdict | Action | Label |
|---|---|---|
| `reproduced` | `triage` | `proofgate:triaged` |
| `needs_information` | `follow_up` | `proofgate:needs-evidence` |
| `not_reproduced` | `follow_up` | `proofgate:needs-evidence` |
| `inconclusive` | `manual_review` | `proofgate:inconclusive` |

## Format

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
      Please add a minimal reproducer, the affected commits and a digest-pinned image.
  not_reproduced:
    action: follow_up
    message: |
      The claimed signal was not observed under the recorded conditions.
      This does not mean the report is false.
  inconclusive:
    action: manual_review
```

- All four verdicts need a rule.
- Each action in use needs at least one label. Labels are limited to 50 characters and must be unique across actions.
- `follow_up` requires a message. Other actions do not accept one.
- Unknown fields, verdicts and actions are errors, as are empty or multiple YAML documents.

## Command line

```sh
proofgate policy validate --policy examples/policy.yml
proofgate policy evaluate --policy examples/policy.yml --bundle out/bundle.json --format json
proofgate policy evaluate --policy examples/policy.yml --verdict needs_information
```

Without `--policy`, the built-in policy is used. `--verdict` is accepted only for `needs_information`, which has no bundle.

`evaluate` checks the bundle's schema and ID but not its signature. Use [`bundle verify --public-key`](signatures.md) for that. The exit code is `0` when a decision was made and `1` for an invalid policy, bundle or argument.

## GitHub Action

Set the `policy` input to apply labels and post follow-up messages on an issue or pull request. The labels must already exist, and the job needs `issues: write`. See [GitHub Action](github-action.md#policy-routing).
