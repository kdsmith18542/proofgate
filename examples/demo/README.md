# Deliberately vulnerable quickstart demo (PG-108)

This is a small, **synthetic** vulnerable project for exercising ProofGate end
to end. It describes no real product or vulnerability and must not be reused as
production code.

## The fictional defect

`project/coupon/checkout.sh` accepts a negative quantity:

```sh
sh ./coupon/checkout.sh -1
# base:      discount=100 total=-1        (exit 0 — bug)
# patched:   error: quantity must be non-negative   (exit 2)
```

`project/repro/run.sh` is the reproducer. On the base commit it prints
`VULNERABLE: negative quantity was accepted` and exits `1`. On the patched
commit it prints `PASS: negative quantity was rejected` and exits `0`. The
recipe therefore uses the default fails-before/passes-after exit codes.

`patched/coupon/checkout.sh` is the candidate fix.

## Run it

From the repository root on a machine with Go, git and a running Docker daemon:

```sh
./examples/demo/run-demo.sh
```

The script:

1. builds `proofgate` (or uses `PROOFGATE_BIN` if set);
2. resolves a digest-pinned local `alpine` image — set
   `PROOFGATE_DEMO_IMAGE=alpine@sha256:...` to avoid pulling, otherwise it
   explicitly runs `docker pull public.ecr.aws/docker/library/alpine:3.20`
   (the official Docker Hub Alpine image mirrored on public ECR);
3. creates a temporary two-commit git repository from the base and patched
   checkout scripts and writes a report using the real commit IDs;
4. generates an Ed25519 key pair and runs `proofgate verify` with 2 runs per
   phase and signing enabled;
5. asserts exit `0`, `reproduced`, `patch_check.passed=true`, the before/after
   logs, and runs `proofgate bundle verify --public-key`.

All temporary demo files are removed on exit. The demo needs network only if it
has to pull the Alpine test image; ProofGate itself never pulls implicitly.

The GitHub Actions **Docker live checks** job runs this script on a clean
`ubuntu-latest` runner (using the already-pinned `PROOFGATE_LIVE_IMAGE`). It
passed in CI run
[`49727981153`](https://github.com/kdsmith18542/proofgate/actions/runs/49727981153)
(the Docker live-checks job took about 36 seconds including the live test
suite, action setup and this demo). See
[ROADMAP.md](../../ROADMAP.md#implementation-status) for the current status.
