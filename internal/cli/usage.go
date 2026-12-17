package cli

import (
	"fmt"
	"io"
	"strings"
)

const exitCodeHelp = `Exit codes (verify and patch-check):
  0  reproduced
  2  not_reproduced
  3  needs_information (incomplete or malformed input; no bundle is written)
  4  inconclusive
  1  usage, configuration, I/O, Docker or other operational error
`

func printUsage(w io.Writer) {
	fmt.Fprint(w, `ProofGate — reproducible evidence before human triage.

Usage:
  proofgate verify [flags]            run the recipe against base, and against a patch when present
  proofgate patch-check [flags]       same, but require a candidate patch (subject.head_commit)
  proofgate bundle verify [flags]     validate bundle schema, bundle_id and optional signature
  proofgate policy validate|evaluate  check a declarative triage policy or evaluate a verdict/bundle
  proofgate history list|show|prune   query or prune local SQLite verification history
  proofgate keygen [flags]            generate an Ed25519 or hybrid signing key pair
  proofgate version                   print version and commit
  proofgate help [command]            show general or command help

Run "proofgate help verify" for verification inputs and flags.

Security: a reproducer is untrusted code. ProofGate only executes it through
the Docker runner with no network, a read-only root filesystem, a non-root
user, dropped capabilities, resource limits and no host secrets or Docker
socket. It never executes a reproducer on the host. Use only repositories and
reports you are authorized to test.

`+exitCodeHelp)
}

func printVerifyUsage(w io.Writer, command string) {
	requiredPatch := ""
	if command == "patch-check" {
		requiredPatch = " (subject.head_commit is required)"
	}
	fmt.Fprintf(w, `Usage:
  proofgate %s --report FILE [flags]

Runs the report's reproducer in an ephemeral, network-isolated Docker container
against the base commit and, when subject.head_commit is present, against that
patched commit%s. Writes bundle.json, bundle.md and bounded logs.

Inputs and flags:
  --report FILE        Report to verify: normalized JSON, Markdown with a fenced
                       "proofgate" metadata block, exported GitHub issue payload,
                       or exported GitHub advisory payload.
  --repo DIR           Local git repository holding the claimed commits.
                       Default: the current directory.
  --image REF          Sandbox image chosen by the operator. Must be
                       digest-pinned: repo@sha256:<64 hex>, or a local
                       sha256:<64 hex> image ID. No implicit pull is attempted.
  --pull               Explicitly pull the digest-pinned --image (repo@sha256:...)
                       before running. Off by default; requires --image. Network
                       is used only for this explicit operator-requested pull
                       and the output is recorded as a bounded, redacted build
                       log artifact.
  --use-report-image   Run the image named in the untrusted report's
                       subject.base_image. Off by default: the report does not
                       choose the sandbox image unless this is passed. The image
                       must already exist locally (it is never pulled) and the
                       bundle records a limitation saying the report chose it.
  --dockerfile FILE    Build the sandbox image from FILE before running.
                       --build-context defaults to FILE's directory.
  --build-context DIR  Explicit build context directory for --dockerfile.
  --compose-file FILE  Read a Compose YAML file and use the selected service's
                       build or digest-pinned image. Runtime Compose settings
                       (volumes, ports, env, privileged, secrets) are ignored;
                       build mapping fields are restricted to context, dockerfile
                       and target.
  --compose-service NAME  Service to use when --compose-file defines more than
                       one; optional when the file has exactly one service.
  --devcontainer PATH  devcontainer.json file (or a directory containing
                       devcontainer.json). Supports image, build {dockerfile,
                       context, target} or a single dockerComposeFile + service.
                       Other devcontainer fields are rejected.
  --allow-build-network  Allow network access for Dockerfile RUN steps during
                       an explicit build. Build network is disabled by default
                       (--network=none). The verification containers always run
                       with network disabled regardless.
  --runs N             Override runs_per_phase (1-50). Precedence: --runs,
                       report recipe, config runs_per_phase.
  --out DIR            Exact output directory. Default:
                       <config output_dir>/<bundle_id>/.
  --config FILE        YAML config file. Default: ./proofgate.yml (or
                       proofgate.yaml) when present, otherwise built-in defaults.
  --sign-key FILE      Signing private key PEM (Ed25519, or hybrid Ed25519 +
                       ML-DSA-65 from "proofgate keygen --scheme hybrid").
                       Without it the bundle is sealed and valid but unsigned.
  --no-history         Do not record this verification in local SQLite history.
                       History failures are warnings; the bundle stays authoritative.
  --assist             Opt in to agent-assisted completion when the report omits
                       its recipe. Off by default; requires --assist-policy,
                       --assist-endpoint, --assist-model and --assist-key-file.
                       Reports that already contain a recipe are verified
                       normally and do not call the model.
  --assist-policy FILE Strict YAML allowlist policy (version: 1, enabled: true,
                       allow_report_sources, allow_repositories, optional
                       max_steps 1-10 and request_timeout_seconds 1-300).
                       Source/repository matching is exact and fail-closed.
  --assist-endpoint URL OpenAI-compatible chat-completions endpoint for
                       --assist. Must be https, or http only for loopback.
                       Redirects and environment proxies are not used.
  --assist-model NAME  Model name sent to the assistant endpoint.
  --assist-key-file FILE
                       File containing the operator-supplied API key (BYO key).
                       Never logged, bundled or passed to the sandbox.
  --assist-log FILE    Standalone redacted assistant action log path. Default:
                       <--out or output_dir>/assist.log. The action log is also
                       included as logs/assist.log in the bundle when produced.
  --isolation PROFILE  Container isolation profile: "docker" (default),
                       "docker_rootless" (requires daemon SecurityOptions to
                       report rootless mode), "gvisor" (Docker runtime
                       "runsc") or "other" (requires --container-runtime NAME
                       such as kata-runtime). Requested runtime/rootless state
                       is verified with the daemon before any run and fails
                       closed with no silent fallback; recorded as
                       environment.isolation. Applies to verification runs and
                       assistant-run sandbox commands; image builds still run
                       on the Docker builder.
  --container-runtime NAME
                       Docker runtime name used only with --isolation other.
                       Must be registered with the daemon; passed as a single
                       --runtime argument. Underlying runtime attestation is
                       not performed.
  -h, --help           Show this help.

Configuration keys (proofgate.yml): version, runs_per_phase, timeout_seconds,
memory_mb, cpu_millis, pids_limit, tmpfs_mb, log_limit_bytes,
log_excerpt_bytes, build_timeout_seconds, isolation, container_runtime,
output_dir, history_path, retention_days. Unknown keys are rejected.
isolation is "docker" (default), "docker_rootless", "gvisor" or "other";
container_runtime is required only for "other".
Set history_path: "" to disable local history. retention_days prunes history rows
(default 90; 0 keeps rows); bundle files are not deleted by retention.

%s
The Docker daemon must be reachable. A prebuilt image must exist locally unless
--pull is passed; build sources are operator-supplied and never read from the
report. Builds record the resulting local image ID as subject.base_image_digest.
The core verification path uses no language model. Optional --assist completion
sends the opted-in report text to the operator-supplied model endpoint, runs
every proposed command only in the Docker sandbox with network disabled, logs
all actions, and still computes the verdict deterministically from recorded
runs. ProofGate never pulls implicitly and never builds or tests live
third-party systems.
`, command, requiredPatch, exitCodeHelp)
}

func printBundleUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  proofgate bundle verify --bundle FILE [--public-key FILE ...]
                         [--revoked-key-id HEX ...] [--revoked-keys-file FILE]
                         [--allow-missing-artifacts]

Validates an evidence bundle against schema 0.1.0, recomputes its
deterministic bundle_id, and — when --public-key is supplied — requires and
verifies its signature (Ed25519, or hybrid Ed25519 + ML-DSA-65 where both
components must verify). Multiple --public-key flags are supported for key
rotation: every supplied key is validated, the signature scheme must match,
and a supplied key is never tried across schemes. Without a public key, the
signature (if any) is reported as NOT verified.

Every artifact declared in the bundle (the run logs, build.log, assist.log)
is then checked against the file at the same relative path beside
bundle.json: its SHA-256 and size must match the bundle, and paths may not
escape the bundle directory (including through symlinks). An edited, swapped
or truncated log fails verification. A missing artifact file also fails,
unless --allow-missing-artifacts is passed, in which case it is reported as
NOT checked.

Exit 0 means schema/bundle-ID consistency checks and artifact file checks
passed (and the signature was verified when a key was supplied); 1 means
verification failed.

Revocation is fail-closed and applies only with --public-key: a bundle whose
signature key_id is revoked, or whose signature verifies with a supplied key
whose computed key ID is revoked (even when key_id is absent), is rejected.
Revocation entries are operator-supplied trust metadata; they do not modify
bundles. Exit 0 never means a revoked key was accepted.

Flags:
  --bundle FILE        Path to bundle.json. Required.
  --public-key FILE    Public key PEM: Ed25519 (SubjectPublicKeyInfo) or a
                       hybrid Ed25519 + ML-DSA-65 public key file from keygen.
                       Repeatable for key rotation.
  --revoked-key-id HEX Revoked 64-lowercase-hex key id. Repeatable; requires
                       at least one --public-key.
  --revoked-keys-file FILE
                       Text file of revoked key ids, one 64-lowercase-hex id
                       per line; blank lines and # comments are ignored.
                       Requires at least one --public-key.
  --allow-missing-artifacts
                       Warn instead of failing when an artifact file is absent
                       beside bundle.json (for example when only bundle.json
                       was shared). Files that are present are still checked;
                       a mismatch always fails.
  -h, --help           Show this help.
`)
}

func printKeygenUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  proofgate keygen [--out DIR] [--scheme ed25519|hybrid]

Generates a signing key pair for evidence bundles. Schemes:
  ed25519  (default) classical Ed25519 key:
             <DIR>/ed25519-private.pem   PKCS#8 private key, mode 0600
             <DIR>/ed25519-public.pem    PKIX public key, mode 0644
  hybrid   hybrid AND composition of Ed25519 + ML-DSA-65 (scheme
           "ed25519+ml-dsa-65"; both signatures are required to verify):
             <DIR>/hybrid-private.pem    two PEM blocks: PKCS#8 Ed25519
                                         private key, then raw ML-DSA-65 key
             <DIR>/hybrid-public.pem     two PEM blocks: PKIX Ed25519 public
                                         key, then raw ML-DSA-65 key

Flags:
  --out DIR            Output directory. Default: .proofgate/keys (gitignored).
  --scheme SCHEME      "ed25519" (default) or "hybrid". The value
                       "ed25519+ml-dsa-65" is accepted as an alias for hybrid.
  -h, --help           Show this help.

Never commit or share the private key. Back it up if signed bundles must be
verifiable later; losing it does not invalidate existing bundles, but prevents
new bundles from being signed with the same key.
`)
}

func printPolicyUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  proofgate policy validate [--policy FILE]
  proofgate policy evaluate [--policy FILE] --bundle FILE [--format text|json]
  proofgate policy evaluate [--policy FILE] --verdict needs_information [--format text|json]

A policy maps each verdict (reproduced, needs_information, not_reproduced,
inconclusive) to one routing action:
  triage         label for human triage
  follow_up      label for follow-up and send a non-accusatory evidence request
  manual_review  label for manual review, without a reporter follow-up

Unknown fields, unknown verdict keys, unknown actions, missing rules and empty
label sets fail closed. Without --policy the built-in default is used (also
shipped as examples/policy.yml). Supplying --verdict without a bundle is
allowed only for needs_information; all other verdicts require a bundle.
Policy evaluation verifies the bundle schema and bundle_id, but does not
verify a signature; use "proofgate bundle verify --public-key" for that. A
policy never closes reports or calls one false.

Flags:
  --policy FILE     Policy YAML; built-in default when omitted.
  --bundle FILE     Evidence bundle.json to evaluate.
  --verdict VALUE   Evaluate without a bundle (only needs_information).
  --format FORMAT   "text" (default) or "json".
  -h, --help        Show this help.
`)
}

func printHistoryUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  proofgate history [list] [filters]
  proofgate history show ID [--json]
  proofgate history prune --older-than-days N [--json]

Query the local SQLite verification history (default .proofgate/history.db,
or config history_path). History stores only verification metadata: repository,
commits, report SHA-256 fingerprint, bundle ID, verdict, patch outcome,
timestamps and bundle path. It never stores report text, logs or secrets.

List filters (combine with AND):
  --repo REPO            exact subject repository
  --report-sha256 HEX    report fingerprint (64 lowercase hex)
  --verdict VERDICT      reproduced, needs_information, not_reproduced or inconclusive
  --since TIME           recorded at/after RFC3339 or YYYY-MM-DD (UTC)
  --until TIME           recorded at/before RFC3339 or YYYY-MM-DD (UTC; whole day)
  --limit N              maximum rows (1-500; default 20)
  --json                 machine-readable output

Common flags:
  --db PATH              SQLite database path (overrides config history_path)
  --config FILE          YAML config used to find the default history_path
  -h, --help             Show this help

Prune removes old history rows only; it never deletes bundle files or logs.
Set retention_days in proofgate.yml to prune automatically after each recorded
verification (0 keeps records forever). The GitHub Action's retention-days input
controls artifact expiry separately.
`)
}

func runHelp(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return ExitOK
	}
	switch args[0] {
	case "verify":
		printVerifyUsage(stdout, "verify")
	case "patch-check":
		printVerifyUsage(stdout, "patch-check")
	case "bundle":
		if len(args) > 1 && args[1] == "verify" {
			printBundleUsage(stdout)
		} else {
			printBundleUsage(stdout)
		}
	case "keygen":
		printKeygenUsage(stdout)
	case "policy":
		printPolicyUsage(stdout)
	case "history":
		printHistoryUsage(stdout)
	case "help":
		printUsage(stdout)
	case "version":
		fmt.Fprintln(stdout, "Usage: proofgate version")
	default:
		return usageError(stderr, "unknown help topic %q", strings.Join(args, " "))
	}
	return ExitOK
}

func hasHelpFlag(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "-help" {
			return true
		}
	}
	return false
}
