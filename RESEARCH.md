# ProofGate — Research Notes

**Research date:** 2026-12-15/16 · **Status:** Evidence summary for the spec; not a literature review.

## The pain in one paragraph

AI has made vulnerability discovery cheap. Validation — deciding if a report is real, whether it can actually be exploited, and whether a patch works — is still human-heavy. That mismatch has produced a flood of unverifiable reports, collapsed signal-to-noise for at least one major open-source bounty program, and forced AI-assisted bug hunters to build their own reproducibility gates. The buyers who manage vulnerability intake need a neutral, evidence-producing layer that sits between finding and human triage.

## Evidence

- **The validation gap is explicit in OpenAI's own research.** [Dynamic Weird Machine Programming](https://openai.com/index/dynamic-weird-machine-programming/) (15 Dec 2026) says finding bugs was often much easier than validating them and that defenders need to know whether a finding is real, what an attacker can do with it, and how urgently to act. It describes impact as roughly exploit reliability × exposed systems × system importance.
- **AI can find real bugs at scale.** [Mozilla's GPT‑6 Cyber case study](https://openai.com/business/customer-stories/mozilla-firefox-security/) (11 Dec 2026) reports 146 Firefox bugs in about three weeks, 17 high-severity, and roughly 8× as many bugs found and fixed as in 2025. The workflow depends on a deterministic gate and a second validating agent.
- **False-positive noise is a real operational failure.** [cURL ended its bug bounty](https://daniel.haxx.se/blog/2026/01/26/the-end-of-the-curl-bug-bounty/) on 31 Jan 2026; Daniel Stenberg reports the confirmed-report rate fell from above 15% to below 5% starting in 2025 and cites an “explosion in AI slop reports.” [The Register](https://www.theregister.com/security/2026/01/21/curl-shutters-bug-bounty-program-to-stop-ai-slop/5063039) covered the shutdown.
- **The problem is not limited to small projects.** [Tom's Hardware](https://www.tomshardware.com/tech-industry/artificial-intelligence/google-suspends-part-of-the-oss-vrp-bug-bounty-program-due-to-an-influx-of-invalid-ai-submissions-product-vulnerability-submissions-ended-october-1) reported Google paused product-vulnerability submissions to its open-source VRP into 2027 after an influx of invalid AI submissions.
- **The best current response is high-touch.** [Patch the Planet](https://openai.com/index/patch-the-planet/) with Trail of Bits assigned security engineers to 19 open-source projects (including the Go project, cURL, NATS, Python and Sigstore) to validate findings and help with patches. That is valuable, but it does not scale to the long tail of projects and ordinary VDPs.
- **Human review is still treated as essential by the labs.** [OpenAI's vulnerability-response post](https://openai.com/index/vulnerability-response-with-ai/) (8 Dec 2026) says the most time-consuming work begins after a report arrives and describes tracing which products/configurations are actually exposed.

## Existing alternatives and why a wedge exists

| Alternative | What it does | Gap ProofGate targets |
|---|---|---|
| OpenAI Codex Security / Patch the Planet | Advanced discovery, validation, patching; invitation/enterprise access; tied to OpenAI models and a select project list | Cross-vendor, independent verification; long-tail access; local/self-hosted trust boundary |
| Bug-bounty platforms and VDPs | Intake, triage, payments | A vendor-neutral evidence gate that any program can require; independent verification of submitted claims |
| AI AppSec tools (Snyk, Corgea, ZeroPath, etc.) | Findings, triage suggestions, fix generation | Independent dynamic reproduction of a claim; evidence that the patch changes behavior |
| Internal scripts / CI | Ad hoc repro checks | Standardized sandbox, verdicts, signed bundles, repeatability, reusable policies |

The white space is not “better vulnerability discovery.” It is independent evidence about an *incoming* report, especially for maintainers and programs that cannot get a Patch the Planet engagement and do not want to trust the reporting model's own vendor.

## Hypotheses to test with customers

1. **H1 — Pain:** Maintainers and VDP owners lose meaningful time to reports that cannot be reproduced, and the problem is worsening.
2. **H2 — Evidence is the missing primitive:** A reproducible, signed bundle with a clear verdict is materially more useful than another AI-written triage summary.
3. **H3 — A payer exists:** At least one of bug-bounty platforms, VDP program owners, AppSec teams or foundations will pay for verification capacity; maintainers alone may not.
4. **H4 — Scope can stay narrow:** Shell/Go-test recipes and Docker isolation are enough for a useful first release.
5. **H5 — Neutrality matters:** Buyers prefer an independent evidence layer over verification supplied only by the model vendor that generated the finding.

## What would change our mind

- Maintainers say they already have an adequate, low-cost reproduction gate and do not need an external tool.
- Every likely payer says their platform already provides this and they will not pay extra.
- The only useful verifications require deep language/exploit-specific work that a small team cannot support across projects.
- A vendor offers cross-model, independent verification for free under an open standard and captures the distribution.

## Sources

- [OpenAI — Dynamic Weird Machine Programming](https://openai.com/index/dynamic-weird-machine-programming/) (15 Dec 2026)
- [OpenAI — How Mozilla used GPT‑6 Cyber to find 146 Firefox bugs](https://openai.com/business/customer-stories/mozilla-firefox-security/) (11 Dec 2026)
- [OpenAI — Patch the Planet](https://openai.com/index/patch-the-planet/)
- [OpenAI — Scaling a coordinated response to critical vulnerabilities](https://openai.com/index/vulnerability-response-with-ai/) (8 Dec 2026)
- [OpenAI — Codex Security: now in research preview](https://openai.com/index/codex-security-now-in-research-preview/)
- [Daniel Stenberg — The end of the curl bug-bounty](https://daniel.haxx.se/blog/2026/01/26/the-end-of-the-curl-bug-bounty/) (26 Jan 2026)
- [The Register — Curl shutters bug bounty program to stop AI slop](https://www.theregister.com/security/2026/01/21/curl-shutters-bug-bounty-program-to-stop-ai-slop/5063039) (21 Jan 2026)
- [Tom's Hardware — Google freezes open-source bug bounty program amid flood of invalid AI slop submissions](https://www.tomshardware.com/tech-industry/artificial-intelligence/google-suspends-part-of-the-oss-vrp-bug-bounty-program-due-to-an-influx-of-invalid-ai-submissions-product-vulnerability-submissions-ended-october-1) (Oct 2026)
- [The Register — OpenAI floats a technique that makes exploits become more effective as they run](https://www.theregister.com/ai-and-ml/2026/12/16/openai-floats-a-technique-that-makes-exploits-become-more-effective-as-they-run/5316880) (16 Dec 2026)
- Broader context: [AI-cyber opportunity brief](../../ai-cyber-go-opportunity-brief.md), Sections 1–4 and 9.

