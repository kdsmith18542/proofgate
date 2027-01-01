# Threat model

ProofGate parses hostile reports and runs untrusted reproducers. This document describes the protections in place, their limits and what remains the operator's responsibility.

## Trust

**Untrusted:** the report, the reproducer, the contents of the repository snapshot, command output and any model output.

**Trusted:** the host kernel, Docker daemon and runtime, Git, the Go toolchain, the sandbox image, build files and contexts, policies and configuration, and the model endpoint if one is used.

A compromise of anything trusted is outside this model. Report-controlled commands run only through `docker run`; there is no host fallback.

## Threats and controls

| Threat | Controls | Remaining risk |
|---|---|---|
| Code execution on the host | Commands run only in a container with no network, a read-only root, a non-root user, no capabilities and resource limits. Optional gVisor, rootless and custom-runtime profiles fail closed. | A kernel, runtime or Docker escape could reach the host. The optional profiles reduce this risk but do not remove it. |
| Injection into Docker commands | Arguments are passed as an array without a shell. Images must be digest-pinned, and paths and runtime names are validated. | A recipe can run any program in the image. |
| Network access | Verification containers have no network. Images are pulled only with `--pull`. | Docker may fetch a missing base image during a build. `--allow-build-network` gives build steps network access. |
| The report choosing its environment | The report's image is ignored unless `--use-report-image` is passed, and is then local only and recorded as a limitation. | With that option, the report's author influences the result. |
| Malicious build files | Only a small set of Compose and dev container fields is accepted. No build arguments, secrets or SSH agents are passed. | Build steps run on the Docker builder, outside the sandbox, and can read the build context. |
| Exposure of host secrets | Containers get a fixed environment, with no host variables, credentials or Docker socket. | A snapshot, image or build context may itself contain secrets. |
| Secrets in logs and bundles | Logs are size-limited. Common token, key and password formats are redacted from logs and error messages. | Redaction is best effort. Unknown, encoded or split secrets can remain. |
| Unsafe repository contents | Snapshots reject absolute paths, `..`, hard links and symbolic links that leave the repository, and limit file and link count and size. Links are created last, so no file is written through one. | Git and its attribute handling are trusted. |
| Malformed reports | Reports are limited to 4 MiB and parsed strictly. | A parser bug could exhaust memory or CPU. |
| Resource exhaustion | Memory, CPU, process, time, `/tmp` and log limits apply, with at most 50 runs per phase. | Limits depend on the host's cgroup configuration. Image size is not limited. |
| Misleading results | Runs are never retried silently. Timeouts, errors and conflicting runs produce `inconclusive`. | Exit codes are the only signal, so a faulty recipe can mislead. |
| Report text in comments and summaries | In `bundle.md`, text that could be a link, mention, issue reference, HTML or Markdown syntax is written as code, so GitHub does not link it or notify anyone. | The text itself is still shown. |
| Report text in CI logs | Diagnostics are written so that report text in an error message cannot act as a GitHub Actions workflow command. The action reads results only from a bundle written by the same run. | Standard output is not changed; the action saves it to a file instead of the log. |
| Changed evidence | The bundle ID, signature and log hashes are checked by `bundle verify`. | An unsigned bundle has no authenticity. A signature is only as trustworthy as the public key's source. |
| A future break of Ed25519 | The hybrid scheme also requires an ML-DSA-65 signature. | Ed25519 is the default, so hybrid keys must be chosen. |
| Stolen signing keys | Private keys are written with mode `0600` and never logged. Key rotation and revocation lists are supported. | There is no HSM support. Verifiers need the current revocation list. |
| Prompt injection with `--assist` | The model can only run sandboxed commands, propose a recipe or stop, within a step limit. An allowlist controls which reports may use it. | A manipulated model can propose a poor recipe. Review the assistant log. |
| Data sent to a model endpoint | Off by default. Uses HTTPS or loopback only, without redirects or environment proxies. | Report excerpts and redacted output leave the host under the provider's terms. |
| History disclosure | Only metadata is stored, in a local file. | The database is not encrypted and includes repository names and paths. |
| Dependencies | Versions are pinned in `go.mod` and `go.sum`. CI runs `govulncheck` and fails if the code can reach a known vulnerability. | Dependencies and container images are trusted inputs. |

## Operator guidance

- Run hostile reports on a dedicated host or disposable VM, and keep Docker and the kernel patched.
- Do not use repositories or build contexts that contain live secrets.
- Avoid `--use-report-image` for reports from untrusted sources.
- Review the recipe and its expected exit codes before relying on a verdict.
- Treat bundles, logs and the history database as sensitive.
- Verify signed bundles with a public key from a trusted channel, and read logs only after `bundle verify` succeeds.
- Before using `--assist`, confirm that you may send the report to the endpoint, and keep the allowlist narrow.

## Out of scope

- Guarantees against kernel or container escapes and side channels
- Multi-tenant or hosted execution
- Attestation of container runtimes and image provenance
- Exploit generation, live-target scanning and automatic closing of reports
