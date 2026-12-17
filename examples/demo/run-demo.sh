#!/bin/sh
# ProofGate deliberately vulnerable demo (PG-108).
#
# Creates a synthetic local git repository, a base commit where the checkout
# accepts a negative quantity, a patched commit that rejects it, a report, an
# Ed25519 key pair, a signed verification and a verified evidence bundle.
# Requires go, git, docker, and a Docker daemon. It never pulls unless
# PROOFGATE_DEMO_IMAGE is unset; set PROOFGATE_DEMO_IMAGE to a locally available
# digest-pinned image (for example alpine@sha256:...) to stay offline.
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)

for tool in go git docker; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "demo: required tool '$tool' is not on PATH" >&2
    exit 1
  fi
done

work=$(mktemp -d "${TMPDIR:-/tmp}/proofgate-demo.XXXXXX")
cleanup() {
  rm -rf "$work"
}
trap cleanup EXIT HUP INT TERM

proofgate_bin="${PROOFGATE_BIN:-}"
if [ -z "$proofgate_bin" ]; then
  echo "demo: building proofgate from $repo_root"
  (cd "$repo_root" && go build -o "$work/proofgate" ./cmd/proofgate)
  proofgate_bin="$work/proofgate"
elif [ ! -x "$proofgate_bin" ]; then
  echo "demo: PROOFGATE_BIN=$proofgate_bin is not executable" >&2
  exit 1
fi

if [ -n "${PROOFGATE_DEMO_IMAGE:-}" ]; then
  image="$PROOFGATE_DEMO_IMAGE"
else
  demo_image_ref="public.ecr.aws/docker/library/alpine:3.20"
  echo "demo: pulling $demo_image_ref to resolve an immutable digest (set PROOFGATE_DEMO_IMAGE to avoid this)"
  docker pull "$demo_image_ref" >/dev/null
  image="$(docker image inspect --format '{{index .RepoDigests 0}}' "$demo_image_ref")"
fi
case "$image" in
  *@sha256:*) ;;
  *)
    echo "demo: image must be digest-pinned (got '$image')" >&2
    exit 1
    ;;
esac

demo="$work/demo"
mkdir -p "$demo/coupon" "$demo/repro"
cp "$script_dir/project/coupon/checkout.sh" "$demo/coupon/checkout.sh"
cp "$script_dir/project/repro/run.sh" "$demo/repro/run.sh"

git -C "$demo" init -q -b main
git -C "$demo" config user.name "ProofGate Demo"
git -C "$demo" config user.email "demo@example.invalid"
git -C "$demo" config commit.gpgsign false
git -C "$demo" config core.autocrlf false
git -C "$demo" add -A
git -C "$demo" commit -q -m "base: negative quantity accepted"
base="$(git -C "$demo" rev-parse HEAD)"

cp "$script_dir/patched/coupon/checkout.sh" "$demo/coupon/checkout.sh"
git -C "$demo" add -A
git -C "$demo" commit -q -m "patch: reject negative quantities"
head="$(git -C "$demo" rev-parse HEAD)"

cat > "$work/report.json" <<EOF
{
  "report_version": 1,
  "claim": {
    "summary": "Demo claim: the checkout accepts a negative quantity and produces a negative total.",
    "source": "manual"
  },
  "subject": {
    "repo": "example.invalid/proofgate-demo",
    "base_commit": "$base",
    "head_commit": "$head"
  },
  "recipe": {
    "type": "shell",
    "command": ["sh", "./repro/run.sh"],
    "runs_per_phase": 2
  }
}
EOF

keys="$work/keys"
out="$work/bundle"
"$proofgate_bin" keygen --out "$keys" >/dev/null

set +e
"$proofgate_bin" verify \
  --report "$work/report.json" \
  --repo "$demo" \
  --image "$image" \
  --out "$out" \
  --sign-key "$keys/ed25519-private.pem" \
  > "$work/verify.out" 2> "$work/verify.err"
code=$?
set -e
if [ "$code" -ne 0 ]; then
  echo "demo: proofgate verify exited $code" >&2
  cat "$work/verify.err" >&2
  cat "$work/verify.out" >&2
  exit 1
fi

echo "demo: proofgate verify output (excerpt)"
sed -n '1,12p' "$work/verify.out"
echo "demo: verifying the signed bundle with the public key"
"$proofgate_bin" bundle verify \
  --bundle "$out/bundle.json" \
  --public-key "$keys/ed25519-public.pem"

for path in bundle.json bundle.md logs/before-1.log logs/before-2.log logs/after-1.log logs/after-2.log; do
  if [ ! -f "$out/$path" ]; then
    echo "demo: expected output $out/$path is missing" >&2
    exit 1
  fi
done
if ! grep -q '^\*\*Verdict:\*\* reproduced' "$work/verify.out"; then
  echo "demo: expected a reproduced verdict" >&2
  exit 1
fi
if ! grep -q 'VULNERABLE: negative quantity was accepted' "$out/logs/before-1.log"; then
  echo "demo: before log does not show the vulnerable signal" >&2
  exit 1
fi
if ! grep -q 'PASS: negative quantity was rejected' "$out/logs/after-1.log"; then
  echo "demo: after log does not show the fixed behavior" >&2
  exit 1
fi

echo "demo: PASS — base reproduced the synthetic defect; patch check passed; signed bundle verified."
