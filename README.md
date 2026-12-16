# ProofGate — Workspace

**Working title:** ProofGate (placeholder) · **Status:** Validation stage, no production code yet · **Updated:** 2026-12-15

> “No reproducible proof, no triage.”

ProofGate is a vendor-neutral verification gate for AI-found vulnerability reports. It takes an incoming report, runs the claimed reproducer in an isolated environment against the vulnerable and patched revisions, and emits a signed evidence bundle with an explicit verdict. Human triage starts only after that gate.

## Why this workspace exists

AI can now find bugs faster than maintainers and vulnerability programs can validate them. cURL ended its bug bounty after its confirmed-report rate fell below 5%; Google paused part of its open-source VRP; Mozilla needed deterministic checks and a second-agent gate to make a 146-bug AI-assisted Firefox run usable. OpenAI's own dynamic-weird-machine work says the harder problem is no longer finding a bug but knowing whether it is real, what it can do, and how urgently to act.

ProofGate is the independent evidence layer for that problem. It does not discover bugs and does not need frontier-model access to do its core job.

## Current state

- Idea screen: **rank 1 of 7** (standalone merit; see the [research brief](../../ai-cyber-go-opportunity-brief.md), Sections 4 and 9).
- Customer validation: not started.
- Code: not started.
- Machine-readable contract: draft evidence-bundle schema `0.1.0` and example are in this workspace.

## Read in this order

1. [SPEC.md](SPEC.md) — problem, users, scope, requirements, architecture, MVP, metrics, pricing, risks.
2. [ROADMAP.md](ROADMAP.md) — validation plan, milestones, tickets and acceptance criteria.
3. [RESEARCH.md](RESEARCH.md) — evidence, sources and open hypotheses.
4. [AGENTS.md](AGENTS.md) — instructions and non-negotiables for coding/research agents.
5. [schemas/evidence-bundle.schema.json](schemas/evidence-bundle.schema.json) and [examples/evidence-bundle.example.json](examples/evidence-bundle.example.json).

## First action

Do not write application code yet. Complete the 15–20 interviews and collect/label 20 real AI-generated reports. The validation gate is in [ROADMAP.md](ROADMAP.md#phase-0--validation-weeks-02). If the gate is passed, build the narrow CLI/sandbox MVP described in the spec.

