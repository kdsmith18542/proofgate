#!/usr/bin/env bash
# Real-Docker conformance gate and cross-verification artifacts for ProofGate.
#
# Runs the same binary against a synthetic repository in the hardened Docker
# runner and records signed bundles for several verdicts. It checks positive
# and negative verification paths (signatures, hybrid signatures, rotation,
# revocation, tampering, policy routing) and writes everything the CI
# cross-verify jobs need to verify these artifacts on other machines.
#
# Requirements: Docker daemon, git, python3, and PROOFGATE_LIVE_IMAGE set to a
# locally available image (repo@sha256:... or sha256:...). Without
# PROOFGATE_BIN, the CLI is built from this repository.
#
# Environment:
#   PROOFGATE_BIN          existing binary to test (default: build from source)
#   PROOFGATE_LIVE_IMAGE   digest-pinned image that exists locally (required)
#   PROOFGATE_GATE_OUT     artifact output directory (default: artifacts/ci-gate)
#   PROOFGATE_GATE_PLATFORM  label recorded in summary.json (default: uname)
set -euo pipefail

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/proofgate-gate.XXXXXX")
cleanup() { rm -rf "$work"; }
trap cleanup EXIT HUP INT TERM

fail() {
  echo "gate: $*" >&2
  exit 1
}

image=${PROOFGATE_LIVE_IMAGE:-}
[ -n "$image" ] || fail "PROOFGATE_LIVE_IMAGE must name a locally available digest-pinned image"
case "$image" in
  sha256:*|*@sha256:*) ;;
  *) fail "PROOFGATE_LIVE_IMAGE must be digest-pinned (sha256:<hex> or repo@sha256:<hex>), got '$image'" ;;
esac

for tool in git docker python3; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool '$tool' is not on PATH"
done

bin=${PROOFGATE_BIN:-}
if [ -z "$bin" ]; then
  command -v go >/dev/null 2>&1 || fail "required tool 'go' is not on PATH when PROOFGATE_BIN is unset"
  echo "gate: building proofgate"
  (cd "$root" && go build -trimpath -o "$work/proofgate" ./cmd/proofgate) || fail "go build failed"
  bin="$work/proofgate"
else
  case "$bin" in
    /*) ;;
    *) bin="$(CDPATH= cd -- "$(dirname -- "$bin")" && pwd)/$(basename -- "$bin")" ;;
  esac
  [ -x "$bin" ] || fail "PROOFGATE_BIN=$bin is not executable"
fi

platform=${PROOFGATE_GATE_PLATFORM:-$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)}
out=${PROOFGATE_GATE_OUT:-$root/artifacts/ci-gate}
case "$out" in
  /*) ;;
  *) out="$(pwd)/$out" ;;
esac
commit=$(git -C "$root" rev-parse --short HEAD 2>/dev/null || echo local)

rm -rf "$out"
mkdir -p "$out/keys" "$out/bundles"

cd "$work"

# A tiny repository with one base commit and a patch commit.
mkdir demo
git -C demo init -q -b main
git -C demo config user.name "ProofGate CI"
git -C demo config user.email "ci@example.invalid"
git -C demo config commit.gpgsign false
git -C demo config core.autocrlf false
printf '#!/bin/sh\necho "VULNERABLE: synthetic defect present"\nexit 1\n' > demo/check.sh
git -C demo add check.sh
git -C demo commit -q -m "base: synthetic defect"
base=$(git -C demo rev-parse HEAD)
printf '#!/bin/sh\necho "PASS: synthetic defect fixed"\nexit 0\n' > demo/check.sh
git -C demo add check.sh
git -C demo commit -q -m "patch: reject synthetic defect"
head=$(git -C demo rev-parse HEAD)

cat > reproduced.json <<EOF
{
  "report_version": 1,
  "claim": {"summary": "CI gate: synthetic defect can be reproduced", "source": "manual"},
  "subject": {
    "repo": "example.invalid/proofgate-ci-gate",
    "base_commit": "$base",
    "head_commit": "$head"
  },
  "recipe": {"type": "shell", "command": ["sh", "./check.sh"], "runs_per_phase": 2}
}
EOF

cat > not-reproduced.json <<EOF
{
  "report_version": 1,
  "claim": {"summary": "CI gate: recipe does not show the defect", "source": "manual"},
  "subject": {"repo": "example.invalid/proofgate-ci-gate", "base_commit": "$base"},
  "recipe": {"type": "shell", "command": ["sh", "-c", "exit 0"], "runs_per_phase": 1}
}
EOF

cat > timeout.json <<EOF
{
  "report_version": 1,
  "claim": {"summary": "CI gate: recipe outlives its timeout", "source": "manual"},
  "subject": {"repo": "example.invalid/proofgate-ci-gate", "base_commit": "$base"},
  "recipe": {"type": "shell", "command": ["sh", "-c", "sleep 30"], "runs_per_phase": 1}
}
EOF

cat > needs-info.json <<EOF
{
  "report_version": 1,
  "claim": {"summary": "CI gate: recipe is missing", "source": "manual"},
  "subject": {"repo": "example.invalid/proofgate-ci-gate", "base_commit": "$base"}
}
EOF

printf 'version: 1\ntimeout_seconds: 1\nruns_per_phase: 1\n' > timeout.yml

# Keys: an Ed25519 key, a hybrid Ed25519 + ML-DSA-65 key, and a second
# Ed25519 key for rotation and revocation checks. ProofGate rotates by trusting
# the new key beside the old one, and revocation lists are plain text files.
"$bin" keygen --out keys/ed >/dev/null
"$bin" keygen --out keys/hybrid --scheme hybrid >/dev/null
"$bin" keygen --out keys/next > keys/next.keygen.txt
new_id=$(sed -n 's/^[[:space:]]*key id:[[:space:]]*//p' keys/next.keygen.txt)
case "$new_id" in
  [0-9a-f][0-9a-f]*) [ "${#new_id}" -eq 64 ] || fail "could not read the new key's id" ;;
  *) fail "could not read the new key's id" ;;
esac
printf '# revoked signing keys\n%s\n' "$new_id" > keys/revocation.txt

mkdir -p bundles logs

# Runs `command`, checks its exact exit code, and keeps its output for errors.
expect_code() {
  want=$1
  shift
  set +e
  "$@" > logs/last.out 2> logs/last.err
  got=$?
  set -e
  if [ "$got" -ne "$want" ]; then
    echo "gate: expected exit $want, got $got: $*" >&2
    cat logs/last.err >&2
    cat logs/last.out >&2
    exit 1
  fi
}

expect_code 0 "$bin" verify --report reproduced.json --repo demo --image "$image" \
  --out bundles/reproduced --sign-key keys/hybrid/hybrid-private.pem --no-history
expect_code 2 "$bin" verify --report not-reproduced.json --repo demo --image "$image" \
  --out bundles/not-reproduced --sign-key keys/ed/ed25519-private.pem --no-history
expect_code 4 "$bin" verify --report timeout.json --repo demo --image "$image" \
  --out bundles/timeout --no-history --config timeout.yml
expect_code 2 "$bin" verify --report not-reproduced.json --repo demo --image "$image" \
  --out bundles/rotated --sign-key keys/next/ed25519-private.pem --no-history
expect_code 3 "$bin" verify --report needs-info.json --repo demo --image "$image" \
  --out bundles/needs-info --no-history
[ ! -e bundles/needs-info/bundle.json ] || fail "needs_information wrote a bundle"

# Positive verification: hybrid signature, Ed25519 signature, unsigned bundle
# consistency, and rotation by trusting the new key beside the old one.
expect_code 0 "$bin" bundle verify --bundle bundles/reproduced/bundle.json --public-key keys/hybrid/hybrid-public.pem
expect_code 0 "$bin" bundle verify --bundle bundles/not-reproduced/bundle.json --public-key keys/ed/ed25519-public.pem
expect_code 0 "$bin" bundle verify --bundle bundles/timeout/bundle.json
expect_code 0 "$bin" bundle verify --bundle bundles/rotated/bundle.json \
  --public-key keys/ed/ed25519-public.pem --public-key keys/next/ed25519-public.pem

# Negative verification: wrong scheme/key, missing rotated key, revocation.
expect_code 1 "$bin" bundle verify --bundle bundles/not-reproduced/bundle.json --public-key keys/hybrid/hybrid-public.pem
# The rotated bundle must not verify from the old key alone, and must not
# verify once the new key is on the revocation list.
expect_code 1 "$bin" bundle verify --bundle bundles/rotated/bundle.json --public-key keys/ed/ed25519-public.pem
expect_code 1 "$bin" bundle verify --bundle bundles/rotated/bundle.json \
  --public-key keys/ed/ed25519-public.pem --public-key keys/next/ed25519-public.pem --revoked-keys-file keys/revocation.txt

# Tampering with bundle metadata or a log must fail artifact verification.
cp -R bundles/reproduced bundles/tampered-bundle
python3 - "$work/bundles/tampered-bundle/bundle.json" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text(encoding="utf-8")
s = s.replace('"verdict": "reproduced"', '"verdict": "not_reproduced"', 1)
p.write_text(s, encoding="utf-8")
PY
expect_code 1 "$bin" bundle verify --bundle bundles/tampered-bundle/bundle.json --public-key keys/hybrid/hybrid-public.pem

cp -R bundles/not-reproduced bundles/tampered-log
printf '\ntampered\n' >> bundles/tampered-log/logs/before-1.log
expect_code 1 "$bin" bundle verify --bundle bundles/tampered-log/bundle.json --public-key keys/ed/ed25519-public.pem

# Policy routing on a verified bundle and on the no-bundle path.
"$bin" policy evaluate --bundle bundles/reproduced/bundle.json --format json > policy-reproduced.json
"$bin" policy evaluate --bundle bundles/timeout/bundle.json --format json > policy-inconclusive.json
"$bin" policy evaluate --verdict needs_information --format json > policy-needs-info.json

# Keep only public artifacts for cross-machine verification.
cp -R bundles/reproduced bundles/not-reproduced bundles/timeout bundles/rotated "$out/bundles/"
cp keys/ed/ed25519-public.pem "$out/keys/ed25519-public.pem"
cp keys/hybrid/hybrid-public.pem "$out/keys/hybrid-public.pem"
cp keys/next/ed25519-public.pem "$out/keys/next-ed25519-public.pem"
cp keys/revocation.txt "$out/keys/revocation.txt"
cp policy-reproduced.json policy-inconclusive.json policy-needs-info.json "$out/"

python3 - "$out" "$platform" "$commit" "$image" <<'PY'
import json, pathlib, sys
out = pathlib.Path(sys.argv[1])
platform, commit, image = sys.argv[2:5]

def load(name):
    return json.loads((out / name).read_text(encoding="utf-8"))

verdicts = {}
bundle_ids = {}
for name in ("reproduced", "not-reproduced", "timeout", "rotated"):
    bundle = json.loads((out / "bundles" / name / "bundle.json").read_text(encoding="utf-8"))
    verdicts[name] = bundle["verdict"]
    bundle_ids[name] = bundle["bundle_id"]

summary = {
    "schema_version": "proofgate-ci-gate/1",
    "platform": platform,
    "commit": commit,
    "image": image,
    "verdicts": verdicts,
    "bundle_ids": bundle_ids,
    "policy_actions": {
        "reproduced": load("policy-reproduced.json")["action"],
        "inconclusive": load("policy-inconclusive.json")["action"],
        "needs_information": load("policy-needs-info.json")["action"],
    },
    "checks": {
        "ed25519": True,
        "hybrid_ed25519_ml_dsa_65": True,
        "rotation": True,
        "revocation": True,
        "wrong_key_rejected": True,
        "bundle_tamper_rejected": True,
        "log_tamper_rejected": True,
        "needs_information_no_bundle": True,
    },
}
(out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY

echo "gate: PASS on $platform (reproduced, not_reproduced, inconclusive, needs_information; hybrid, rotation, revocation, tamper)"
