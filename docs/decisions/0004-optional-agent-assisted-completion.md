# ADR 0004 — Optional agent-assisted completion (FR-09/PG-401)

- **Status:** Accepted
- **Date:** 2026-12-16
- **Decision owner:** Project owner (delegated implementation)

## Context

FR-09 calls for optional, customer-supplied-model agent-assisted completion of
an incomplete reproducer. It must be disabled by default, require an explicit
flag and a policy allowlist, log all agent actions, and keep the agent from
accessing the network. The core verification path and verdict must remain
deterministic and model-free.

Reports are untrusted input and may contain prompt-injection text. Model
output is likewise untrusted. A model provider key is a secret, and sending
report content or command output to a model endpoint moves data outside the
local trust boundary and must be an explicit operator decision.

## Decision

1. **Separate, opt-in path only.** Normal `verify`/`patch-check` behavior is
   unchanged and still rejects a missing recipe with `needs_information`.
   With explicit `--assist`, a report may omit its recipe; claim and subject
   remain mandatory and strict. If a report already contains a recipe, it is
   verified normally and the model is not called.
2. **Explicit flag plus strict allowlist policy.** `--assist` additionally
   requires `--assist-policy FILE`, `--assist-endpoint URL`, `--assist-model
   NAME` and `--assist-key-file FILE`. The policy is strict YAML (`version: 1`,
   `enabled: true`, exact non-empty `allow_report_sources` and
   `allow_repositories`, optional `max_steps` 1–10 default 4 and
   `request_timeout_seconds` 1–300 default 30). Unknown fields, disabled
   policies, empty lists, wildcards/duplicates and out-of-range values fail
   closed. Authorization is checked before any Docker or model interaction.
3. **BYO OpenAI-compatible endpoint and key.** No provider, endpoint, model or
   key is built in. The key is read only from the operator-supplied file,
   never from environment variables, never logged or bundled, and sent only
   as a bearer header. The endpoint must be `https`, or `http` only for a
   loopback host; embedded credentials, fragments, redirects and environment
   proxies are refused. Request/response bodies, content size and request
   timeout are bounded.
4. **Untrusted model output becomes a small JSON action protocol.** The model
   may only return one strict JSON object per turn: `run` (an argv array),
   `recipe` (a recipe object validated by the existing recipe package), or
   `stop`. The report text and command output are labelled untrusted data in
   the prompt. Invalid JSON/actions/recipes are rejected, logged and returned
   to the model for correction within the bounded step count.
5. **Every command runs in the existing hardened sandbox.** `run` executes
   only through `sandbox.Runner` (`docker run` with `--network=none`,
   `--pull=never`, read-only root and `/workspace`, non-root UID, dropped
   capabilities, fixed environment, resource/log limits and timeout cleanup).
   There is no host execution and no network override for agent commands. The
   model never receives host files or secrets directly.
6. **Complete action logging.** Model request metadata, response content,
   parsed actions, sandbox commands/results/outputs and final status are
   redacted best effort and written to a bounded action log. The log is saved
   as a mode-0600 standalone file (default `<--out or output_dir>/assist.log`,
   or `--assist-log FILE`) even on stop/API failure, and added as
   `logs/assist.log` in the bundle when verification proceeds. The evidence
   schema 0.1.0 is unchanged; bundles carry an assistant-used limitation.
7. **Verdict remains deterministic.** After an assistant recipe is proposed,
   it is validated and runs through the normal verification and patch-check
   pipeline. The verdict comes only from the recorded runs. An assistant that
   stops or fails to produce a valid recipe within `max_steps` produces
   `needs_information` (exit 3) with no bundle; model/transport failures are
   operational errors (exit 1).

## Consequences

- FR-09 is implemented without a new dependency (standard-library HTTP/JSON
  client) and without weakening the default offline/model-free path.
- When explicitly enabled, opted-in report text and redacted command output
  leave the host to the operator's chosen model endpoint; operators must
  ensure that data flow is permitted for their environment. The API key file
  must be protected.
- The model can be prompt-injected into proposing bad commands, but those
  commands run only in the hardened sandbox with network disabled and are
  logged; the operator still reviews the bundle and limitations.
- Built-in providers/model SDKs, streaming, tool/network expansion for agent
  commands, automatic exploit generation and hosted multi-tenant execution
  remain out of scope.
- Validated by mocked-endpoint/fake-sandbox tests and CI run
  `49893143807` (both jobs passed on `main`); no real external provider is
  called in CI.
