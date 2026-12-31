# Security Policy

ProofGate runs untrusted vulnerability reports and reproducers, so we take
security reports about ProofGate itself seriously.

## Supported versions

ProofGate is pre-release software. Security fixes are made on `main`; no
released version is currently supported.

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion for a suspected
vulnerability.**

Report it privately through GitHub's private vulnerability reporting:

https://github.com/kdsmith18542/proofgate/security/advisories/new

Please include:

- the affected commit or version and the relevant command or Action input;
- the impact and a realistic attack scenario;
- minimal reproduction steps or a proof of concept;
- which component is involved (report ingestion, workspace snapshot, sandbox
  runner, image build/pull, optional assistant, evidence bundle, signing or
  verification, policy, history, or the GitHub Action);
- any suggested fix or mitigation.

Use synthetic examples and redact logs. Do not include live secrets,
credentials, private repository contents, real vulnerability reports or
personal data in a report or attached bundle.

## Scope

In scope: vulnerabilities in ProofGate's own code, CLI, GitHub Action,
cryptographic signing/verification, policy handling, local history and the
documented security boundary in [`docs/threat-model.md`](docs/threat-model.md).

Out of scope:

- flaws in Docker, the host kernel, container runtimes or other trusted
  dependencies (report those to their maintainers);
- the documented limitations of Docker isolation, best-effort log redaction,
  optional isolation profiles, key rotation/revocation lists, or the optional
  model-assisted mode;
- third-party repositories, services or live targets tested with ProofGate;
- missing features already listed as unsupported in the documentation.

## Research expectations

Only test repositories, systems and deployments you own or are explicitly
authorized to test. Never test live third-party systems, access data you do not
own, or include other people's data or live secrets in a report. Keep testing
minimal and stop once you have enough evidence to demonstrate the issue.

## What to expect

This is a volunteer, pre-release project with no bug-bounty program and no
guaranteed response time. We will try to acknowledge a report, assess it,
coordinate a fix and disclose it responsibly. Please allow time for a fix
before public disclosure. Credit can be given if you want it.
