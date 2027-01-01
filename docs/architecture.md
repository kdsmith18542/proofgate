# Architecture

ProofGate turns an untrusted vulnerability report into a claim and a recipe, runs the recipe in Docker against one or two commits, applies fixed verdict rules and writes an evidence bundle.

## Packages

| Package | Responsibility |
|---|---|
| `cmd/proofgate` | Entry point |
| `internal/cli` | Commands, flags and exit codes |
| `internal/config` | YAML configuration |
| `internal/ingest` | Report parsing: JSON, Markdown, GitHub issue and advisory exports |
| `internal/recipe` | Recipe defaults and validation |
| `internal/workspace` | Read-only commit snapshots made with `git archive` |
| `internal/imagepin` | Validation of digest-pinned image references |
| `internal/imagebuild` | Sandbox image pulls and builds |
| `internal/sandbox` | Docker runner, limits and cleanup |
| `internal/verifier` | Run classification and verdict rules |
| `internal/evidence` | Bundle creation, bundle ID, signing, verification and Markdown |
| `internal/redact` | Secret redaction |
| `internal/policy` | Verdict routing |
| `internal/history` | SQLite history |
| `internal/assist` | Optional recipe completion by a model |
| `internal/model` | Shared types |
| `internal/version` | Build identity |
| `schemas` | Evidence bundle JSON Schema |

## Verification flow

1. Parse and validate the report. Report URLs are never fetched.
2. Check the Docker daemon and the requested isolation profile.
3. Export the base commit, and the patched commit if given, into read-only snapshots. The working tree is not touched. See [repository snapshots](#repository-snapshots).
4. Resolve the sandbox image.
5. Run the recipe `runs_per_phase` times on each commit.
6. Evaluate the verdict and the patch check.
7. Build, validate and optionally sign the bundle.
8. Write the logs and `bundle.md`, then `bundle.json` last.

If the report cannot be verified as given, ProofGate exits `3` without a bundle. Operational failures before the first run exit `1` without a bundle. Once runs have started, a bundle is written for every verdict, and a run that could not start is recorded as an error.

## Repository snapshots

A snapshot contains the files, directories and symbolic links of one commit, up to 100,000 entries and 1 GiB. Submodules appear as empty directories.

A symbolic link must be relative and must resolve inside the snapshot, including through other links. Its target may be missing. ProofGate refuses a commit if it contains:

- an absolute link, or one that leads outside the repository at any step
- a loop, or a link that follows more than 8 links
- a link whose path conflicts with another entry, or whose target contains a backslash or is longer than 1,024 bytes
- more than 10,000 links

Links are created after all files are written, so nothing is written through a link. On Windows hosts, a commit that contains any symbolic link is refused.

## Recipes

A recipe is an argument array run inside the container, never through a host shell. Its type is `shell`, `go_test` or `command`. The expected exit codes before and after the patch must differ, and they define the vulnerable signal. ProofGate does not interpret program output. [Report formats](../examples/reports/README.md) lists every field.

## Sandbox images

The operator chooses the image. A report cannot select one, name a build file or trigger a pull.

| Source | Options | Accepted input |
|---|---|---|
| Local image | `--image` | `repo@sha256:<digest>` or a local `sha256:<id>` |
| Pulled image | `--image` with `--pull` | `repo@sha256:<digest>` |
| Dockerfile | `--dockerfile`, `--build-context` | The context defaults to the Dockerfile's directory |
| Compose | `--compose-file`, `--compose-service` | The service's digest-pinned `image`, or `build` with `context`, `dockerfile` and `target` |
| Dev container | `--devcontainer` | `name`, `image`, `build` with `context`, `dockerfile` and `target`, or one `dockerComposeFile` with `service` |
| Image named in the report | `--use-report-image` | Must exist locally; recorded as a limitation in the bundle |

Compose runtime settings such as volumes, ports and environment are ignored. Other Compose build keys and dev container fields are rejected.

Builds run on the Docker builder, outside the verification sandbox, so review build files and contexts first. Build steps have no network unless you pass `--allow-build-network`. No build arguments, secrets or SSH agents are forwarded. The image ID or digest is recorded in `subject.base_image_digest`, and pull or build output is saved as `logs/build.log`.

## Sandbox

Each run uses a new container with:

- `--network=none` and `--pull=never`
- a read-only root filesystem and the commit snapshot read-only at `/workspace`
- a size-limited writable `/tmp`
- user `65534:65534`, all capabilities dropped and `no-new-privileges`
- memory, swap, CPU, process and time limits
- a fixed set of environment variables, with nothing passed through from the host
- no Docker socket or credentials

Containers are removed after each run, including after a timeout. A failed cleanup is reported.

### Isolation profiles

Set `isolation` in the configuration or pass `--isolation`:

| Profile | Requirement |
|---|---|
| `docker` (default) | None; uses the daemon's default runtime |
| `docker_rootless` | The daemon reports rootless mode |
| `gvisor` | The `runsc` runtime is registered with Docker |
| `other` | The runtime named by `--container-runtime`, such as `kata-runtime`, is registered with Docker |

ProofGate checks the requirement before any run. If it is not met, it exits `1` and does not fall back to a weaker profile. The profile applies to verification runs and assistant commands, not to image builds, and is recorded in the bundle.

ProofGate does not install or attest runtimes. CI tests the default profile on a live Docker daemon; the other profiles are tested only against a simulated Docker CLI, so validate them on your own host.

## Verdict rules

Each run is classified by its exit code: the expected "before" code is the vulnerable signal, the expected "after" code is no signal, and anything else is an error. The first matching rule applies:

1. `needs_information`: runs are missing or their number is wrong.
2. `inconclusive`: a run on the base commit timed out or failed, or the runs disagree.
3. `reproduced`: every run on the base commit showed the signal.
4. `not_reproduced`: no run on the base commit showed the signal.

The patch check passes only if the verdict is `reproduced` and every run on the patched commit shows no signal. Every bundle lists the limitations of its result.

## Evidence bundle

The format is defined by [`evidence-bundle.schema.json`](../schemas/evidence-bundle.schema.json), version 0.1.0. See the [example](../examples/evidence-bundle.example.json).

`bundle_id` is the SHA-256 of the bundle's canonical JSON without `bundle_id`, `signature`, `created_at` and each run's `started_at` and `duration_ms`. Runs with the same inputs and observations therefore get the same ID.

Canonical JSON has sorted keys and no insignificant whitespace. It differs from RFC 8785 in that U+2028 and U+2029 are escaped.

Each run has a redacted, size-limited log file whose hash is stored in the bundle. [Signatures](signatures.md) describes signing and verification.

## Assisted completion

A report without a recipe normally exits `3`. With `--assist`, ProofGate can ask a model to propose one. This is off by default and requires:

- `--assist-policy`: a YAML file listing the allowed report sources and repositories, matched exactly. See [`assist-policy.yml`](../examples/assist-policy.yml).
- `--assist-endpoint`: an OpenAI-compatible chat completions URL. It must use HTTPS, except on a loopback address.
- `--assist-model`: the model name.
- `--assist-key-file`: a file containing your API key.

The endpoint receives report metadata, a redacted report excerpt and redacted command output. The model can only run a command in the sandbox without network access, propose a recipe, or stop. The policy limits the number of steps to between 1 and 10.

A proposed recipe is validated and then verified like any other, so the verdict still follows the fixed rules. If no valid recipe results, ProofGate exits `3`. The actions are logged to `assist.log`, or the file given by `--assist-log`, and included in the bundle. The API key is never logged or passed to the sandbox.

Reports that already have a recipe never use the model.

## Not supported

- Symbolic links that are absolute, leave the repository or form a loop, and any symbolic links on Windows hosts
- Dev container features, lifecycle commands and mounts
- Multiple Compose files, build arguments and build secrets
- Direct Firecracker or Kubernetes execution
- Image provenance or SBOM checks
- Sigstore signing
- A hosted or multi-tenant service
