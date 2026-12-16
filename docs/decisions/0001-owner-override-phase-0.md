# ADR 0001 — Owner overrides the Phase 0 gate to start development

- **Status:** Accepted
- **Date:** 2026-12-15
- **Decision owner:** Project owner

## Context

The workspace baseline (`981f8be`) is explicitly a validation-stage project.
`README.md`, `AGENTS.md` and `ROADMAP.md` say not to scaffold a Go module or
write production code until the Phase 0 gate is met: 15+ interviews, 20
labelled reports, 3 maintainer pilot commitments and 2 paid-buyer signals.
None of those items has been completed or is claimed as complete.

On 2026-12-15 the owner instructed: **“start development of this project with
local git.”** The working directory for that instruction is this ProofGate
workspace, which selects ProofGate as the project to develop.

## Decision

The owner's instruction is treated as an explicit override of the Phase 0 gate
for the purpose of starting implementation. Development proceeds as a narrow,
local-first Go MVP slice (roadmap tickets PG-101 through PG-106 first), with a
local git repository and no remote configured by this decision.

This override does **not**:

- mark the validation gate as passed;
- claim customer validation, pilot commitments or paid-buyer evidence;
- authorize contacting real maintainers, third parties or live targets;
- authorize publishing the repository or choosing a license.

## Consequences

- `README.md` and `ROADMAP.md` show development as started under this explicit
  override while keeping the validation gate open and visible.
- Validation work (interviews, labelled reports, schema review, go/no-go)
  remains a parallel obligation, not a completed prerequisite. If validation
  later fails, the kill/pivot criteria still apply.
- The implementation must stay narrow and security-first: the core verdict is
  deterministic and model-free, reproducers never run on the host, the network
  is disabled by default, and no report is called “false” merely because it was
  not reproduced.
- Because the gate was not met, public-launch, hosted-service, pricing and
  license decisions remain deferred.

## Later update

On 2026-12-16 the owner separately authorized creating a repository on GitHub
and pushing it. That instruction is recorded in [ADR 0002](0002-private-github-remote-and-docker-host.md);
the repository is private, and public launch and license selection remain
deferred.
