# Quickstart

This guide verifies one synthetic report from start to finish. For a single command that does the same, run the [demo](../examples/demo/README.md).

## Prerequisites

- Go 1.27.5 or newer
- Git
- A running Docker daemon and the `docker` CLI

Build the CLI and add it to your `PATH`:

```sh
go build -o bin/proofgate ./cmd/proofgate
export PATH="$PWD/bin:$PATH"
```

On Windows, build `bin\proofgate.exe` instead.

## 1. Generate a signing key

```sh
proofgate keygen
```

This writes `ed25519-private.pem` and `ed25519-public.pem` to `.proofgate/keys/`. Keep the private key secret. For a post-quantum hybrid key, use `proofgate keygen --scheme hybrid`. See [signatures](signatures.md).

## 2. Create a sample repository

The reproducer exits `1` on the first commit and `0` on the second, which acts as the patch.

```sh
DEMO="$(mktemp -d)"
git init -q -b main "$DEMO"
git -C "$DEMO" config user.name "ProofGate Demo"
git -C "$DEMO" config user.email "demo@example.invalid"
mkdir "$DEMO/repro"
cat > "$DEMO/repro/run.sh" <<'EOF'
#!/bin/sh
if grep -q "^patched" value.txt; then
  echo "PASS: input rejected"
  exit 0
fi
echo "claimed signal: input was accepted"
exit 1
EOF
echo "unpatched" > "$DEMO/value.txt"
git -C "$DEMO" add -A
git -C "$DEMO" commit -q -m "base"
BASE="$(git -C "$DEMO" rev-parse HEAD)"
echo "patched" > "$DEMO/value.txt"
git -C "$DEMO" commit -q -am "candidate patch"
PATCH="$(git -C "$DEMO" rev-parse HEAD)"
```

The container sees the commit read-only at `/workspace`. Only `/tmp` is writable.

## 3. Choose a sandbox image

ProofGate accepts only digest-pinned images and never pulls one unless you pass `--pull`.

```sh
docker pull public.ecr.aws/docker/library/alpine:3.20
IMAGE="$(docker image inspect --format '{{index .RepoDigests 0}}' public.ecr.aws/docker/library/alpine:3.20)"
```

You can also build the image from a Dockerfile, a Compose service or a `devcontainer.json`. See [sandbox images](architecture.md#sandbox-images).

## 4. Write a report

```sh
cat > report.json <<EOF
{
  "report_version": 1,
  "claim": {
    "summary": "Demo: the unpatched input is accepted.",
    "source": "manual"
  },
  "subject": {
    "repo": "local/proofgate-demo",
    "base_commit": "$BASE",
    "head_commit": "$PATCH"
  },
  "recipe": {
    "type": "shell",
    "command": ["sh", "./repro/run.sh"],
    "runs_per_phase": 3
  }
}
EOF
```

Leave out `head_commit` to test only the vulnerable commit. [Report formats](../examples/reports/README.md) describes every field.

## 5. Verify and sign

```sh
proofgate verify \
  --report report.json \
  --repo "$DEMO" \
  --image "$IMAGE" \
  --out out \
  --sign-key .proofgate/keys/ed25519-private.pem
```

The expected verdict is `reproduced` with exit code `0`, six runs and a passed patch check. The output directory contains `bundle.json`, `bundle.md` and `logs/`.

## 6. Check the bundle

```sh
proofgate bundle verify \
  --bundle out/bundle.json \
  --public-key .proofgate/keys/ed25519-public.pem
```

This checks the schema, bundle ID, log files and signature. Without `--public-key`, the signature is not checked.

## Configuration

ProofGate reads `proofgate.yml` or `proofgate.yaml` from the working directory, or the file passed with `--config`. Unknown keys and out-of-range values are rejected. The defaults are:

```yaml
version: 1
runs_per_phase: 3
timeout_seconds: 120
memory_mb: 512
cpu_millis: 1000
pids_limit: 128
tmpfs_mb: 64
log_limit_bytes: 1048576
log_excerpt_bytes: 4096
build_timeout_seconds: 600   # image pulls and builds
isolation: docker
container_runtime: ""        # only with isolation: other
output_dir: .proofgate/runs
history_path: .proofgate/history.db   # "" disables history
retention_days: 90           # history rows only; 0 keeps them forever
```

The number of runs comes from `--runs`, then the report, then the configuration. Without `--out`, bundles go to `<output_dir>/<bundle_id>/`.

## Live Docker tests

These tests are skipped unless `PROOFGATE_LIVE_IMAGE` names a local digest-pinned image. Run the packages one at a time, because they inspect each other's containers:

```sh
PROOFGATE_LIVE_IMAGE="$IMAGE" go test -p 1 -v ./internal/sandbox ./internal/cli -run TestLive -timeout 8m
```

To test an isolation profile that your Docker host supports:

```sh
PROOFGATE_LIVE_IMAGE="$IMAGE" PROOFGATE_LIVE_ISOLATION=gvisor \
  go test -p 1 -v ./internal/sandbox -run TestLiveStrongerIsolation
```

For `PROOFGATE_LIVE_ISOLATION=other`, also set `PROOFGATE_LIVE_CONTAINER_RUNTIME`.

## Troubleshooting

| Message or result | What to check |
|---|---|
| Docker runner is not available | The daemon is running and `docker` is on `PATH`. |
| Docker exit 125 or an image error | The image exists locally and the digest is correct, or pass `--pull`. |
| `base_commit` not found | The commit exists in the repository passed with `--repo`. |
| No pinned or operator-chosen container image | Pass `--image` or a build source. The report's own image is used only with `--use-report-image`. |
| Invalid sandbox image source | The build definition uses only the [supported fields](architecture.md#sandbox-images). |
| Sandbox image preparation failed | The pull or build failed or timed out. Build steps have no network unless you pass `--allow-build-network`. |
| Unsafe archive, symbolic link | The named link is absolute, leaves the repository or forms a loop. See [repository snapshots](architecture.md#repository-snapshots). |
| Symbolic links are not supported on Windows hosts | Run ProofGate on Linux or macOS, or in WSL 2, for this commit. |
| `inconclusive` with timeouts | The recipe does not hang; then raise `timeout_seconds`. |
| Patch check did not pass | Read `patch_check.note` in the bundle. |
| Requested isolation is not available | The Docker daemon reports the runtime or rootless mode. ProofGate does not fall back to a weaker profile. |
| Assistant failed | The endpoint, key file and `request_timeout_seconds`. The assistant log is still written. |
