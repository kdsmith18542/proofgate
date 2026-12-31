# Demo

A synthetic vulnerable project that shows a full verification. Do not use its code elsewhere.

[`project/coupon/checkout.sh`](project/coupon/checkout.sh) accepts a negative quantity, and [`patched/coupon/checkout.sh`](patched/coupon/checkout.sh) rejects it. The reproducer, [`project/repro/run.sh`](project/repro/run.sh), exits `1` on the vulnerable version and `0` on the patched one.

With Go, Git and Docker available, run from the repository root:

```sh
./examples/demo/run-demo.sh
```

The script creates a temporary repository with both versions, verifies and signs the result, and checks the signature. It exits `0` only if the defect is reproduced and the patch passes. Temporary files are removed afterwards.

| Variable | Effect |
|---|---|
| `PROOFGATE_DEMO_IMAGE` | Use this local digest-pinned image instead of pulling Alpine 3.20 from Amazon ECR Public |
| `PROOFGATE_BIN` | Use this ProofGate binary instead of building one |
