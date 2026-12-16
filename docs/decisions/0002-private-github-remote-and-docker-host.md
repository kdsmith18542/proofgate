# ADR 0002 — Private GitHub remote and Docker host constraint

- **Status:** Accepted
- **Date:** 2026-12-16
- **Decision owner:** Project owner

## Context

ADR 0001 treated “start development of this project with local git” as
authorization to begin implementation only. It explicitly did not authorize
publishing the repository. On 2026-12-16 the owner instructed: create a
repository on GitHub for this project, push it, and set up Docker for this
environment if possible.

The local repository had no remote at that point. The host is Windows 10 Pro
1909 (build 18363), the current session is not elevated (UAC is enabled), and
neither WSL nor a container runtime is installed.

## Decision

1. **Create a private GitHub repository** at
   [`kdsmith18542/proofgate`](https://github.com/kdsmith18542/proofgate), add it
   as `origin`, and push `main`. The owner authorized creating and pushing the
   repository; **private** visibility is the conservative default while the
   validation gate is open, no license has been chosen and the project has not
   been prepared for public launch.
2. **Keep visibility and licensing open.** Making the repository public,
   selecting a license and publishing releases still require an explicit owner
   decision. The Phase 0 validation gate remains open (ADR 0001).
3. **Run CI on pushes.** The existing `.github/workflows/ci.yml` runs race
   tests, vet, gofmt and the CLI help smoke test. It passed on the push that
   introduced this record.
4. **Do not force-install Docker on this host.** Docker Desktop 4.103.0
   requires Windows 10 22H2 (build 19045) or newer and an elevated install;
   this host is build 18363, the current token is non-elevated with UAC enabled,
   and WSL2/Hyper-V optional features are not enabled. Winget has no
   user-scope installer for Docker Desktop. Installing a Linux-VM fallback via
   software emulation would not integrate with ProofGate's current local
   bind-mount runner without additional design, so it was not attempted.
5. **Use GitHub-hosted Docker for live validation.** Add opt-in live tests
   (`TestLive*`, gated by `PROOFGATE_LIVE_IMAGE`) and a **Docker live checks**
   CI job that pulls `alpine:3.20`, pins its resulting digest and runs the real
   sandbox and signed CLI flow. On 2026-12-16 run `49726481981` passed both CI
   jobs on `main`: Docker server 29.4.2, image
   `alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc`.
   This validates PG-103/PG-104 on a Linux Docker host without installing
   anything on the local Windows machine.

## Consequences

- `origin` is `https://github.com/kdsmith18542/proofgate.git`; `main` tracks
  `origin/main`. Pushes use the owner's authenticated `gh` / git credentials.
- The private remote and its Actions runs are not a public release. Keep the
  validation gate, license choice and no-accusation rules intact.
- Live Docker verification for PG-103/PG-104 is performed by the GitHub
  Actions **Docker live checks** job; it passed, including signed patch
  verification, `not_reproduced`, `inconclusive` timeout, network blocking,
  fixed environment, non-root/read-only isolation and cleanup.
- Local live Docker remains unavailable on this Windows host. A supported local
  host needs an elevated install of Docker Desktop on Windows 10 22H2+ /
  Windows 11 (with WSL2 or Hyper-V enabled and a reboot where required), or a
  Linux/macOS host with Docker. No Docker binaries, WSL features or system
  settings were changed by this work.
- At the time of this decision the deliberately vulnerable demo/quickstart
  (PG-108) and GitHub Action (PG-107) were still open; both were delivered
  later the same day. See the update below.

## Update — action and demo delivered (2026-12-16)

PG-107 and PG-108 are implemented and live-validated. The composite action at
the repository root passed a manual-dispatch run (`49727599037`) that uploaded
an artifact and left issue comments at zero, then a label-triggered run
(`49727736768`) that uploaded the artifact and posted the explicitly enabled
comment on the synthetic issue #1. The deliberately vulnerable checkout demo
(`examples/demo/run-demo.sh`) built ProofGate, made two real commits, produced
a signed reproduced bundle and verified it with the public key inside CI run
`49727981153`. PG-202 (policy gate and reporter follow-up) and PG-203 (SQLite
history and row retention) were then delivered and live-tested; see
[`ROADMAP.md`](../../ROADMAP.md#implementation-status) and
[`docs/policy.md`](../../docs/policy.md), [`docs/history.md`](../../docs/history.md).
The local Windows 10 1909 host still has no Docker; remaining engineering is
FR-02 build support/image pulling, hardening and later backlog items.
