# Unauthenticated request to /v1/orders/coupon causes a panic when a coupon code contains an oversized multibyte value.

This is a synthetic ProofGate example report. It describes a fictional
`checkout-api` and a fictional vulnerability; nothing here refers to a real
product, person or deployment. The reproducer is illustrative only and is
never executed by the ingest package.

```proofgate
claim:
  source: github_advisory
  report_url: https://example.invalid/example/checkout-api/security/advisories/GHSA-example-0001
subject:
  repo: example.invalid/example/checkout-api
  base_commit: 4f3c2b1a9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a
  head_commit: 9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b
  base_image: ghcr.io/example/checkout-api@sha256:246002ea8ce703c3ff5761e64b4483c5cf4b2a012e300dfef7576b01165cbaa6
recipe:
  type: shell
  command: ["sh", "./repro/run.sh"]
```

The summary above comes from the H1 heading. The recipe omits `runs_per_phase`,
`working_dir` and both expected exit codes to show the defaults: three runs per
phase, working directory `/workspace`, exit code 1 before the patch and 0 after.
