# PG-001 — 20-minute interview guide

**Purpose:** understand how maintainers, VDP/bug-bounty leads and AppSec leads
handle incoming AI-generated vulnerability reports, what evidence they trust,
and whether a verification gate has a payer. **Do not pitch ProofGate until the
final 2 minutes.**

**Target mix (acceptance):** 15+ completed interviews; at least 10 maintainers,
3 VDP/bug-bounty leads and 2 AppSec leads. Track anonymized IDs only.

## Before the interview

- Ask permission to take notes/record and explain how anonymized quotes may be
  used. Do not collect secrets or real vulnerability details; ask about process
  and recent report *types*, not embargoed specifics.
- Record only: date (coarse), anonymized participant ID (e.g. `M-01`), role,
  org type/size, consent status. Keep contact details outside this repo.
- Timebox: 2 min context, 8 min recent reports/workflow, 5 min trust/evidence,
  3 min budget/owner, 2 min optional concept reaction + referrals.

## Script

### 1. Context (2 min)

1. “What's your role and roughly how many vulnerability or security reports do
   you handle in a typical month?”
2. “Which channels do they arrive through — private advisories, issue tracker,
   bug bounty/VDP, email, scanners, internal teams?”

### 2. Last 10 reports and current workflow (8 min)

3. “Think of the last 10 AI-generated or AI-assisted vulnerability reports you
   received. What did that batch look like?”
4. “Walk me through the most recent one from arrival to decision. What did you
   read first, what did you run, who else was involved, and how long did it
   take?”
5. “How many of those 10 could you reproduce or confirm? How many were
   incomplete, unbuildable, duplicate, speculative or wrong?”
6. “What do you do with an incomplete report now? Do you ask the reporter for a
   reproducer, try to build one yourself, or close/deprioritize it? What does
   that follow-up look like?”
7. “What tools or scripts support this today — CI, local Docker, issue
   templates, a triage bot, a bounty-platform test harness? Where do they
   break down?”
8. “Has the mix changed in the last 6–12 months? What got better or worse?”

### 3. Trust requirements and evidence (5 min)

9. “What would you need to see to treat a report as ready for engineering
   triage without redoing the work yourself?”
10. “Imagine a short evidence bundle: the commit, container digest, exact
    recipe command, observed exit codes/log excerpts, before/after patch runs,
    limitations, and an optional signature. Which parts would you trust, and
    what is missing or would make you suspicious?”
11. “How important are reproducibility, isolation from your host/secrets,
    offline/local operation, an open schema, and vendor neutrality? What about
    a web dashboard vs CLI/CI output?”
12. “Would you rather the tool say ‘not reproduced under these conditions’,
    ‘needs information’ or something else? How should it talk to reporters
    without sounding accusatory?”
13. “Who would need to approve running untrusted reproducers in your
    environment — you, security, platform/CI?”

### 4. Budget, ownership and buying process (3 min)

14. “Whose budget would a verification/triage tool come from? Who signs off?”
15. “What do you spend today on triage time, bounty payouts for invalid
    reports, scanner/tooling, or contractor help? Is there a paid-pilot path
    or is this only useful free?”
16. “If this existed, would a prerequisite be a hosted service, or is a
    local CLI/GitHub Action better? What data could never leave your
    environment?”
17. “Who else on the platform/VDP/foundation side should we talk to?”

### 5. Optional concept reaction at the end (last 2 min only)

Only after the workflow/budget questions: show the one-line concept **“No
reproducible proof, no triage”** and, if useful, the synthetic example bundle
in [`examples/evidence-bundle.example.json`](../examples/evidence-bundle.example.json).
Ask:

18. “What problem does this solve for you — if any? What would make you try a
    pilot, and what would kill your interest?”
19. “Can we follow up with a synthetic demo or a small pilot on one repository
    you own?”

Do not claim live validation, customer logos, hosted availability or pricing
commitments.

## Role-specific probes

- **Maintainer:** time lost per report, triage/morale, Go/container repos vs
  other ecosystems, GitHub Action fit, local Docker constraints, patch checks.
- **VDP / bug-bounty lead:** reporter quality, duplicate/invalid trend, false
  positives, platform-side verification/triage features, researcher experience,
  policy/label follow-ups, willingness to pay or integrate.
- **AppSec lead:** internal report intake, compliance/data residency, signing,
  audit trail, SDLC integration, procurement/SSO/HSM needs, hosted vs
  self-hosted constraints.

## Anonymized notes template

```text
Participant ID: M-01 | VDP-01 | AS-01
Date (coarse): YYYY-MM
Role: maintainer / VDP / bug-bounty / AppSec
Org type/size (no name): OSS project ~10k stars / platform / enterprise ~5k staff
Consent: notes only / recording allowed / quote use allowed
Reports/month and channels:
Last-10 impression:
Current workflow and time spent:
Biggest pains (verbatim anonymized quotes, ≤2 lines each):
Existing tools/workarounds and gaps:
Trust/evidence requirements:
Local vs hosted / security constraints:
Budget owner and signal: strong / weak / none / unknown (short evidence)
Pilot interest: yes / maybe / no / unknown
Referrals offered: number only (keep names out of repo)
Follow-up: consent details stored externally
```

## Signal definitions (for PG-005 evidence)

- **Strong paid-buyer signal:** named budget owner, existing spend or approved
  paid-pilot process, and a concrete next step (pilot/LOI/procurement).
- **Weak signal:** pain acknowledged and pilot interest, but no budget owner or
  timeline.
- **None/negative:** no pain, no budget, or “would only use free internal tool”.
- **Pain signal:** specific recent reports + measured/estimated time lost +
  current workaround, not just agreement with the premise.

## Progress table

| Participant ID | Type | Consent | Notes complete | Pain severity (1–5) | Paid signal | Pilot next step |
|---|---|---|---:|---:|---|---|
| _None yet — add real consented entries outside/only if anonymized_ | | | | | | |

## Synthesis (complete after interviews)

- Top three pain points:
- Most common current workarounds:
- Top trust blockers/requirements:
- Payer/budget patterns:
- Surprising contradictions and what would change the plan:
