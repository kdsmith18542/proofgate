# Quickstart

This walks through one synthetic verification end to end with the real CLI and
the Docker runner. It uses a tiny local git repository and a locally available
`alpine` image; no live vulnerability or third-party system is tested. An
[automated demo](../examples/demo/README.md) runs the whole flow in one command;
the manual walkthrough below explains each step.

> **Verification status of this slice:** the CLI, ingestion, verdict, evidence
> and signing paths are covered by automated tests. The Docker runner and
> snapshot workspace are covered by unit tests with an injected fake Docker
> command and by a live GitHub Actions job (`Docker live checks`, Docker
> 29.4.2, digest-pinned `alpine`) exercising isolation, network blocking, fixed
> environment, timeout cleanup, signed patch verification, `not_reproduced`,
> `inconclusive` paths, explicit image builds (Dockerfile, Compose,
> devcontainer; CI run `49880338557`) and the deliberately vulnerable demo
> below. Optional assistant completion is covered by mocked-endpoint and
> fake-sandbox tests (CI run `49893143807`); CI makes no real external model
> call. The optional gVisor isolation profile is covered by fake-Docker/runner
> tests; no live gVisor runtime is installed in CI (latest full CI pass:
> `49941137688`). The current
> Windows 10 1909 host cannot run Docker
> Desktop without an OS update and elevation, so the exact commands below were
> not run on this host; use a supported Docker host or CI. If Docker is
> unavailable, `proofgate verify` exits `1` with a clear error. See
> [ROADMAP.md](../ROADMAP.md#implementation-status) and
> [ADR 0002](decisions/0002-private-github-remote-and-docker-host.md).

## Prerequisites

- Go 1.27.5 or newer (`go.mod` targets `go 1.27.5`).
- Git on `PATH`.
- A running Docker daemon and the `docker` CLI on `PATH`.
- A digest-pinned image that already exists locally (pull it yourself if
  needed), or an operator-supplied Dockerfile/Compose/devcontainer definition
  to build one. ProofGate **never pulls implicitly**; `--pull` performs an
  explicit digest-pinned pull and build/network behavior is described below.

Build and run the checks:

```text
go build -o bin/proofgate ./cmd/proofgate
go test ./...
go vet ./...
```

On Windows the binary is `bin\proofgate.exe`; use it wherever `proofgate`
appears below.

On a Docker-capable host you can run the same opt-in live tests used by CI:

```sh
docker pull public.ecr.aws/docker/library/alpine:3.20
PROOFGATE_LIVE_IMAGE="$(docker image inspect --format '{{index .RepoDigests 0}}' public.ecr.aws/docker/library/alpine:3.20)"
PROOFGATE_LIVE_IMAGE="$PROOFGATE_LIVE_IMAGE" go test -p 1 -v ./internal/sandbox ./internal/cli -run 'TestLive' -timeout 8m
```

Run the packages serially (`-p 1`): the cleanup assertions inspect containers
labelled `proofgate.managed=true`, so parallel packages could see each other's
in-flight containers. Without `PROOFGATE_LIVE_IMAGE`, these tests skip and the
normal unit suite runs offline with the fake Docker command.

## Automated demo (fastest path)

On a Docker-capable host, from the repository root:

```sh
./examples/demo/run-demo.sh
```

It builds ProofGate, creates a synthetic two-commit repository where a
deliberately buggy checkout accepts a negative quantity and a candidate patch
rejects it, writes a report with the real commit IDs, generates an Ed25519 key,
runs a signed `proofgate verify` (2 runs per phase), and verifies the resulting
bundle with the public key. It exits `0` only if the verdict is `reproduced`,
the patch check passed, the before/after logs show the expected behavior, and
the signature verifies.

The script uses an existing digest-pinned image when
`PROOFGATE_DEMO_IMAGE=alpine@sha256:...` is set; otherwise the demo script
externally pulls the official Alpine image from the public ECR mirror
(`public.ecr.aws/docker/library/alpine:3.20`) to resolve its digest. ProofGate
itself does not pull implicitly. The GitHub Actions Docker live-checks job runs this script on
a clean `ubuntu-latest` runner, and also exercises explicit Dockerfile/Compose/
devcontainer image builds. See [the demo README](../examples/demo/README.md)
for the synthetic defect and files.

## 1. Generate a signing key

```text
proofgate keygen
```

This writes `.proofgate/keys/ed25519-private.pem` (mode `0600`) and
`.proofgate/keys/ed25519-public.pem`. `.proofgate/` is gitignored. Keep the
private key secret. The tool refuses to overwrite existing keys. Use
`--out DIR` to choose another directory.

For a hybrid post-quantum-ready key pair instead, run
`proofgate keygen --scheme hybrid`. It writes `hybrid-private.pem` and
`hybrid-public.pem` (scheme `ed25519+ml-dsa-65`; both the Ed25519 and ML-DSA-65
signatures are required to verify). The rest of the flow is identical — pass
`--sign-key .proofgate/keys/hybrid-private.pem` and
`--public-key .proofgate/keys/hybrid-public.pem`. See
[signatures.md](signatures.md) for the exact key format and verification rules.

## 2. Prepare a tiny local repository

These commands create a deliberately simple demonstration, not a real
vulnerability. The script exits `1` on the base commit and `0` after the
"fix" commit, which is the fails-before/passes-after contract.

```sh
DEMO="$(mktemp -d)"
cd "$DEMO"
git init -b main
git config user.name "ProofGate Demo"
git config user.email "demo@example.invalid"
mkdir repro
cat > repro/run.sh <<'EOF'
#!/bin/sh
if grep -q "patched" value.txt; then
  echo "PASS: patched input accepted"
  exit 0
fi
echo "claimed signal: unpatched input was accepted"
exit 1
EOF
chmod +x repro/run.sh
echo "unpatched" > value.txt
git add -A
git commit -m "base"
BASE="$(git rev-parse HEAD)"
echo "patched" > value.txt
git commit -am "candidate patch"
PATCH="$(git rev-parse HEAD)"
echo "base=$BASE patch=$PATCH"
cd -
```

The container sees the commit tree read-only at `/workspace`, so the script
must not need to write inside `/workspace`; `/tmp` is a writable bounded tmpfs.

## 3. Choose a digest-pinned local image

The image must provide `/bin/sh`. If the Alpine image is not present locally,
pull it explicitly (this is the operator's network action, not ProofGate's).
The examples use the official Docker Hub image mirrored on public ECR to avoid
anonymous Docker Hub rate limits:

```sh
docker pull public.ecr.aws/docker/library/alpine:3.20
IMAGE="$(docker image inspect --format '{{index .RepoDigests 0}}' public.ecr.aws/docker/library/alpine:3.20)"
echo "$IMAGE"
```

`$IMAGE` looks like `alpine@sha256:<64 hex>`. Pass it as `--image`; only
digest-pinned references are accepted. ProofGate passes `--pull=never` to the
verification container, so a missing local image fails with a clear error
rather than silently fetching content. To let ProofGate perform the pull
itself, pass `--pull` together with a `repository@sha256:<64 hex>` reference;
that explicit pull is bounded, redacted and recorded as `logs/build.log`.

### Or build the sandbox image

Build inputs are operator-supplied and never read from the untrusted report.
Choose one source (they are mutually exclusive with `--image`):

```sh
# Dockerfile + implicit context (the Dockerfile's directory)
proofgate verify --report report.json --repo "$DEMO" \
  --dockerfile path/to/Dockerfile --out out

# Explicit build context
proofgate verify --report report.json --repo "$DEMO" \
  --dockerfile path/to/Dockerfile --build-context path/to/context --out out

# Compose service (one service may be selected implicitly)
proofgate verify --report report.json --repo "$DEMO" \
  --compose-file compose.yml --compose-service sandbox --out out

# Strict devcontainer.json subset (file or directory)
proofgate verify --report report.json --repo "$DEMO" \
  --devcontainer .devcontainer/devcontainer.json --out out
```

Supported definitions:

- A **Dockerfile** path with an optional build context directory (defaults to
  the Dockerfile's directory).
- A **Compose YAML** file with a selected service whose `image` is
  digest-pinned or whose `build` mapping uses only `context`, `dockerfile` and
  `target`. Runtime Compose settings (volumes, ports, environment, privileged,
  secrets) are ignored because ProofGate runs its own hardened container; other
  build keys fail closed.
- A **devcontainer.json** with JSONC comments/trailing commas accepted and only
  `name`, `image` (digest-pinned), `build {dockerfile, context, target}` or a
  single `dockerComposeFile` plus `service`. Features, mounts, runArgs,
  lifecycle commands and other fields fail closed.

Builds pass `--network=none` for `RUN` steps by default, no build args/secrets/
SSH, and record the resulting local image ID as `subject.base_image_digest`.
Use `--allow-build-network` only when a build explicitly needs to fetch
dependencies; verification containers still run with `--network=none`. Build
output is stored as `logs/build.log`. Build steps execute on the Docker
builder, so review build definitions and contexts first (see
[threat-model.md](threat-model.md)).

## 4. Write a report

Create `report.json` in the original directory (replace `<BASE>` and `<PATCH>`
with the values printed above; `base_image` is informational and ignored
unless you pass `--use-report-image`, so always pass `--image`):

```json
{
  "report_version": 1,
  "claim": {
    "summary": "Demo: unpatched input causes the reproducer to exit with the vulnerable signal.",
    "source": "manual"
  },
  "subject": {
    "repo": "local/proofgate-demo",
    "base_commit": "<BASE>",
    "head_commit": "<PATCH>"
  },
  "recipe": {
    "type": "shell",
    "command": ["sh", "./repro/run.sh"],
    "runs_per_phase": 3
  }
}
```

`head_commit` is optional for `verify`; when present, the after phase runs
against it. `patch-check` requires it. Omit `head_commit` to run only the
vulnerable phase. See [report formats](../examples/reports/README.md) for field
rules, Markdown/GitHub report encodings and defaults.

## 5. Verify and sign

```sh
proofgate verify \
  --report report.json \
  --repo "$DEMO" \
  --image "$IMAGE" \
  --out out \
  --sign-key .proofgate/keys/ed25519-private.pem
echo "exit: $?"
```

For the synthetic setup expect exit code `0`, verdict `reproduced`, six runs
(three before with exit `1`, three after with exit `0`), and
`patch_check.passed: true`. The command writes:

```text
out/
  bundle.json
  bundle.md
  logs/before-1.log ... logs/after-3.log
```

`out/bundle.md` is also printed to stdout with a short explanation of the
verdict. To run only the patch gate, use `proofgate patch-check` with the same
flags and a report that has `head_commit`.

## 6. Verify the evidence bundle

```sh
proofgate bundle verify \
  --bundle out/bundle.json \
  --public-key .proofgate/keys/ed25519-public.pem
```

Expect `Consistency: schema valid, bundle_id matches contents` and
`Signature: VERIFIED (Ed25519, key id ...)`, exit `0`. With a hybrid key the
line is `Signature: VERIFIED (hybrid Ed25519 + ML-DSA-65, key id ...)`; the
public-key file's scheme must match the bundle's signature scheme.

Without `--public-key`, `bundle verify` checks the schema and `bundle_id` only.
If the bundle is signed it prints a warning that the signature was **not**
verified. A `bundle_id` is a content identifier, not authenticity: anyone can
edit an unsigned bundle and recompute it. Authenticity requires a trusted
public key.

During key rotation, pass both old and new public keys (repeat
`--public-key`). To reject bundles signed by a compromised key, add
`--revoked-key-id <64-lowercase-hex-id>` or `--revoked-keys-file FILE` along
with the trusted public key(s); revocation flags require at least one
`--public-key` and fail closed. See [signatures.md](signatures.md#key-rotation-and-revocation-pg-111).

The example bundle shipped in [`examples/`](../examples/README.md) can be
checked without Docker:

```text
proofgate bundle verify --bundle examples/evidence-bundle.example.json
```

## 7. Optional agent-assisted completion (off by default)

The core verification path never calls a model. If a report omits its recipe,
normal `verify` exits `3` (`needs_information`). An operator can explicitly opt
in to an OpenAI-compatible model endpoint with their own key and a strict
allowlist policy (see [examples/assist-policy.yml](../examples/assist-policy.yml)):

```yaml
# assist-policy.yml — edit the exact repository and source for your report
version: 1
enabled: true
allow_report_sources:
  - manual
allow_repositories:
  - example.invalid/proofgate-demo
max_steps: 4
request_timeout_seconds: 30
```

```sh
printf '%s\n' "$MODEL_API_KEY" > /tmp/proofgate-assist-key
chmod 600 /tmp/proofgate-assist-key

proofgate verify \
  --report report-without-recipe.json \
  --repo "$DEMO" \
  --image "$IMAGE" \
  --out out \
  --assist \
  --assist-policy assist-policy.yml \
  --assist-endpoint https://api.example.invalid/v1/chat/completions \
  --assist-model your-model-name \
  --assist-key-file /tmp/proofgate-assist-key \
  --assist-log out/assist.log
```

Behavior and requirements:

- `--assist` requires `--assist-policy`, `--assist-endpoint`, `--assist-model`
  and `--assist-key-file`. Unknown policy fields, disabled policies, empty or
  duplicate allowlists and out-of-range `max_steps` (1–10) or
  `request_timeout_seconds` (1–300) fail closed. Report source and exact
  `subject.repo` must both match the allowlist.
- The endpoint must be `https`, or `http` only for a loopback host (for local
  mocks/proxies). Embedded credentials, fragments, redirects and environment
  proxies are refused. The API key is read only from the file, sent only in the
  Authorization header, scrubbed from returned content/errors, and never
  logged, bundled or passed to the sandbox.
- Reports that already contain a recipe are verified normally and do not call
  the model.
- The model receives report metadata, a bounded/redacted report excerpt and,
  on later turns, redacted sandbox output marked as untrusted data. It must
  return one strict JSON object per turn: `run` (argv command), `recipe`, or
  `stop`. Invalid responses are rejected and returned for correction within
  `max_steps`.
- Every `run` command executes only through the hardened Docker sandbox in the
  base snapshot (`--network=none`, read-only root and `/workspace`, non-root,
  bounded resources and output); there is no host execution or network
  override. A proposed recipe is validated and then verified through the
  normal deterministic before/after pipeline.
- All actions are redacted best effort and logged to a mode-`0600` standalone
  file (default `<--out or output_dir>/assist.log` or `--assist-log`) even if
  the assistant stops or the API fails, and included as `logs/assist.log` in
  the bundle when verification proceeds. Bundles carry an assistant-used
  limitation.
- Assistant `stop` or no valid recipe within `max_steps` exits `3`
  (`needs_information`) with no bundle; model/transport failures exit `1`.
  The assistant log is still written. No real external provider is called by
  the test suite; tests use mocked local HTTP endpoints and fake sandboxes.

## 8. Optional stronger isolation profiles

The default `isolation: docker` uses the Docker daemon's default runtime.
Choose a stricter profile by flag or config:

```sh
# gVisor via the Docker runsc runtime
proofgate verify --report report.json --repo "$DEMO" --image "$IMAGE" \
  --isolation gvisor --out out

# Rootless Docker daemon (verified via daemon SecurityOptions)
proofgate verify --report report.json --repo "$DEMO" --image "$IMAGE" \
  --isolation docker_rootless --out out

# Any runtime registered with the Docker daemon (for example Kata)
proofgate verify --report report.json --repo "$DEMO" --image "$IMAGE" \
  --isolation other --container-runtime kata-runtime --out out
```

```yaml
# proofgate.yml
isolation: other
container_runtime: kata-runtime
```

Behavior:

- `gvisor` requires `runsc` in
  `docker info --format '{{json .Runtimes}}'` and passes `--runtime=runsc`.
- `docker_rootless` requires `name=rootless` in
  `docker info --format '{{json .SecurityOptions}}'` and adds no `--runtime`
  flag.
- `other` requires `--container-runtime NAME` (or config `container_runtime`),
  requires the runtime in the daemon's `.Runtimes`, and passes
  `--runtime=<name>`.
- `container_runtime` is rejected with `docker`, `docker_rootless` and
  `gvisor`. All preflights run before snapshots, image work, assistant calls or
  any run; missing/malformed data, rootful daemons, unavailable runtimes or
  runners that cannot verify exit `1` with no bundle and no silent fallback.
- Verification and assistant-run containers receive the selected runtime where
  applicable; bundles record `environment.isolation` (`docker`,
  `docker_rootless`, `gvisor` or `other`) plus a profile-specific limitation.
  Default `docker` runs omit `--runtime`.
- Image build `RUN` steps still execute on the Docker builder. ProofGate does
  not install/configure runtimes, implement direct Firecracker/Kubernetes
  execution, detect rootless mode by socket ownership or attest runtime
  identity; custom runtimes are operator-registered. These paths are
  unit-tested with a fake Docker CLI; validate them on your host before relying
  on them.

On a host with a stronger backend installed, run the opt-in live isolation
check (skipped unless the environment variables are set):

```sh
# Requires PROOFGATE_LIVE_IMAGE to be a local digest-pinned image.
PROOFGATE_LIVE_IMAGE="$IMAGE" PROOFGATE_LIVE_ISOLATION=gvisor \
  go test -p 1 -v ./internal/sandbox -run TestLiveStrongerIsolation
# Other profiles: docker_rootless, docker, other (with
# PROOFGATE_LIVE_CONTAINER_RUNTIME=kata-runtime).
```

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | `reproduced` (or non-verification command succeeded) |
| 1 | usage, config, I/O, signing, Docker or other operational error |
| 2 | `not_reproduced` |
| 3 | `needs_information` — incomplete/malformed report, recipe, image/build definition, commit, or assistant stop/no recipe; no bundle |
| 4 | `inconclusive` — timeout, error or conflicting vulnerable-phase runs |

`patch-check` uses the same codes. A patch that does not pass is recorded in
`patch_check.passed: false`; it does not get a separate exit code.

## Configuration

ProofGate reads `proofgate.yml` (or `proofgate.yaml`) in the working directory
if present, or `--config FILE`. Unknown keys are rejected. Defaults:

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
build_timeout_seconds: 600
isolation: docker
container_runtime: ""
output_dir: .proofgate/runs
history_path: .proofgate/history.db
retention_days: 90
```

`--runs N` overrides the report and config. Without `--out`, a bundle is
written under `<output_dir>/<bundle_id>/`. A run that exceeds
`timeout_seconds` is recorded as `timeout`; timeouts, errors or conflicting
before runs yield `inconclusive`. `--image` chooses the sandbox image; `subject.base_image` is used only with
`--use-report-image` (local only, never pulled, recorded as a limitation);
`--dockerfile`/`--compose-file`/`--devcontainer` override both with an explicit
build. `build_timeout_seconds` limits explicit image pulls/builds.
`history_path: ""` or `--no-history` disables local history; `retention_days: 0`
keeps rows forever (default 90 prunes old history rows only, not bundle files).

## Policy and history

Every completed verification is recorded in local SQLite history unless
disabled. Query it with:

```sh
proofgate history
proofgate history list --repo example.invalid/proofgate-demo --json
proofgate history show 1
proofgate history prune --older-than-days 30
```

See [history.md](history.md) for all filters, the metadata-only contents,
privacy notes and retention behavior.

The optional policy gate is declarative and fail-closed. Validate or evaluate
the default policy locally:

```sh
proofgate policy validate --policy examples/policy.yml
proofgate policy evaluate --policy examples/policy.yml --bundle proofgate-evidence/bundle.json
proofgate policy evaluate --policy examples/policy.yml --verdict needs_information --format json
```

In the GitHub Action, supplying `policy: examples/policy.yml` opts into label
routing and non-accusatory follow-up comments. See [policy.md](policy.md) and
[github-action.md](github-action.md) for the live routing evidence.

## Common problems

| Symptom | What to check |
|---|---|
| `Docker runner is not available` / exit 1 | Is the Docker daemon running and `docker` on `PATH`? |
| Docker exit 125 / image error | The image is not local or the reference is wrong. Pull it explicitly (or pass `--pull` with a `repo@sha256:` reference) and use its digest. ProofGate never pulls implicitly. |
| `needs_information: ... base_commit ... not found` | The commit must exist in the `--repo` git repository. Short hashes (7+ hex) are resolved there. |
| `needs_information: no pinned container image` / `no operator-chosen container image` | Pass `--image repo@sha256:<64 hex>`, or build with `--dockerfile`, `--compose-file` or `--devcontainer`. To run the image the report names, pass `--use-report-image` (it must already be local). |
| `needs_information: invalid sandbox image source` | Check the build definition path/fields; malformed, ambiguous or unsupported Dockerfile/Compose/devcontainer inputs exit 3 without a bundle. |
| `sandbox image preparation failed` / exit 1 | The explicit pull or Docker build failed or timed out. Check the bounded error tail, Dockerfile `RUN` steps, local base image availability and `build_timeout_seconds`. Build `RUN` steps have no network unless `--allow-build-network` is explicitly passed. |
| `unsafe archive: ... symlink ...` | The selected commit contains a symlink; this slice rejects symlinks when snapshotting. |
| `inconclusive` with `timeout` runs | Raise `timeout_seconds` only after checking that the recipe is not hanging; review `runs[]` and logs. |
| `Patch check did not pass` | The after runs still showed the signal, were inconsistent/timed out, or the before phase never reproduced the signal. See `patch_check.note`. |
| `--assist` error / missing flags | `--assist` needs `--assist-policy`, `--assist-endpoint`, `--assist-model` and `--assist-key-file`; the policy source/repo must match exactly. Reports with a recipe ignore the assistant. |
| Assistant `needs_information` / exit 3 | The model returned `stop` or no valid recipe within `max_steps`. Review the standalone assistant log; no bundle was written. |
| `assistant failed` / exit 1 | The model endpoint was unreachable, returned non-HTTP-200/malformed/oversized data, timed out, or redirected. Check the endpoint policy, key file and `request_timeout_seconds`; the action log is still written. |
| `requested isolation ... is not available` / exit 1 | The requested runtime or rootless state was not reported by the Docker daemon. Register/install the runtime (or use a rootless daemon) or use `--isolation docker`; ProofGate never silently falls back. |
| `--isolation` / `isolation` error | Accepted: `docker`, `docker_rootless`, `gvisor`, `other`. `other` needs `--container-runtime`/`container_runtime`; `container_runtime` is rejected with the other profiles. Direct Firecracker/Kubernetes execution and runtime attestation are not implemented. |

For the security model and remaining risks, read
[threat-model.md](threat-model.md). For internals, see
[architecture.md](architecture.md).
