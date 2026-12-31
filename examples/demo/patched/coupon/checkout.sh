#!/bin/sh
# Synthetic patched checkout logic for the ProofGate demo: reject negative
# quantities with a validation error. This is a deliberately small demo, not
# production code.
quantity="${1:-0}"
if [ "$quantity" -lt 0 ]; then
  echo "error: quantity must be non-negative" >&2
  exit 2
fi
echo "discount=0 total=$quantity"
