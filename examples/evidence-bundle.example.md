# ProofGate evidence bundle

**Verdict:** reproduced

**Bundle ID:** `c40cc0b10580870e473858ec4815fb396d6398e7edc500319e25ce2cda761d8c`
**Created at:** `2026-12-15T18:42:10Z`
**Generator:** proofgate `0.1.0-dev`
**Signature:** none (unsigned bundle; bundle ID is not an authenticity proof)

## Claim

> Unauthenticated request to `/v1/orders/coupon` causes a panic when a coupon code contains an oversized multibyte value.

- **Source:** `github_advisory`
- **Report URL:** `https://example.invalid/example/checkout-api/security/advisories/GHSA-example-0001`
- **Report SHA-256:** `727cefbe65992f59fe3594bc63baf80775303aff7fbba0b88b0769a984e7311e`

## Subject

| Field | Value |
|---|---|
| Repository | `example.invalid/example/checkout-api` |
| Base commit | `4f3c2b1a9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a` |
| Base image digest | `sha256:246002ea8ce703c3ff5761e64b4483c5cf4b2a012e300dfef7576b01165cbaa6` |
| Patched commit | `9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b` |

## Environment

| Field | Value |
|---|---|
| Runner | `docker/27.0.0-example` |
| Isolation | docker |
| Network | disabled |
| OS / architecture | linux / `amd64` |
| Limits | timeout 120 s, memory 512 MB, CPU 1000 millicores |

## Recipe

| Field | Value |
|---|---|
| Type | shell |
| Command (argv) | `["sh","./repro/run.sh"]` |
| Working directory | `/workspace` |
| Runs per phase | 3 |
| Expected before exit code | 1 |
| Expected after exit code | 0 |

## Runs

| Phase | # | Exit | Duration | Outcome | Signal |
|---|---:|---:|---:|---|---|
| before | 1 | 1 | 4183 ms | `vulnerable_signal` | exit code 1 matched the expected vulnerable exit code |
| before | 2 | 1 | 4266 ms | `vulnerable_signal` | exit code 1 matched the expected vulnerable exit code |
| before | 3 | 1 | 4349 ms | `vulnerable_signal` | exit code 1 matched the expected vulnerable exit code |
| after | 1 | 0 | 3761 ms | `no_vulnerable_signal` |  |
| after | 2 | 0 | 3822 ms | `no_vulnerable_signal` |  |
| after | 3 | 0 | 3883 ms | `no_vulnerable_signal` |  |

## Patch check

Evaluated: yes. **Result: passed.**

- **Evaluated:** true
- **Passed:** true
- **Base commit:** `4f3c2b1a9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a`
- **Patched commit:** `9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b`
- **Note:** Patch check passed: the patched revision did not produce the vulnerable signal in any of the 3 after runs.

## Artifacts

| Path | Size (bytes) | SHA-256 | Redacted | Description |
|---|---:|---|---|---|
| `logs/before-1.log` | 297 | `ae5ca90748c3088e75aa7ca5e1fc94e6e8db5d19f82afff87a3e732351b9f211` | false | Log output from before phase, run 1 |
| `logs/before-2.log` | 297 | `ae5ca90748c3088e75aa7ca5e1fc94e6e8db5d19f82afff87a3e732351b9f211` | false | Log output from before phase, run 2 |
| `logs/before-3.log` | 297 | `ae5ca90748c3088e75aa7ca5e1fc94e6e8db5d19f82afff87a3e732351b9f211` | false | Log output from before phase, run 3 |
| `logs/after-1.log` | 92 | `1173832a692bc5cba3de1cd1f7273d33af7d898038c1c88ff1f5c91c7c7c6b66` | false | Log output from after phase, run 1 |
| `logs/after-2.log` | 92 | `1173832a692bc5cba3de1cd1f7273d33af7d898038c1c88ff1f5c91c7c7c6b66` | false | Log output from after phase, run 2 |
| `logs/after-3.log` | 92 | `1173832a692bc5cba3de1cd1f7273d33af7d898038c1c88ff1f5c91c7c7c6b66` | false | Log output from after phase, run 3 |

## Limitations

- This verification covers only the conditions recorded in this bundle (repository revision, recipe, environment, and limits); behavior may differ in other deployments or configurations.
- Reproduction under these conditions does not by itself establish exploitability in every deployment.
- The verdict is a reproducibility result, not a guarantee that no other vulnerability exists.
- A reproduced verdict confirms only the observed behavior under the recorded recipe and conditions; it does not establish the full scope, severity, or impact of the issue.
- The patch check passed only under the recorded conditions: the patched revision did not produce the observed signal in the after runs, which does not prove the patch is complete, safe, or effective for other inputs.
- This bundle was produced by ProofGate's deterministic verifier; no language model was used to decide the verdict.
- An optional signature, when present, binds the canonical bundle content to a signing key; it does not by itself prove the claim or establish that the signer is trustworthy.

---

This summary is rendered from bundle.json. The JSON bundle, its bundle ID and any verified signature are authoritative.
