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

## Consequences

- `origin` is `https://github.com/kdsmith18542/proofgate.git`; `main` tracks
  `origin/main`. Pushes use the owner's authenticated `gh` / git credentials.
- The private remote and its Actions runs are not a public release. Keep the
  validation gate, license choice and no-accusation rules intact.
- Live Docker verification (PG-103/PG-104 acceptance and the PG-108 demo)
  remains open. A supported host needs an elevated install of Docker Desktop on
  Windows 10 22H2+ / Windows 11 (with WSL2 or Hyper-V enabled and a reboot where
  required), or a Linux/macOS host with Docker. No Docker binaries, WSL
  features or system settings were changed by this work.
