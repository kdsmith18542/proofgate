#!/bin/sh
# Synthetic checkout logic for the ProofGate demo. It is deliberately buggy:
# negative quantities are accepted and produce a negative total. Do not use
# this as real code.
quantity="${1:-0}"
if [ "$quantity" -lt 0 ]; then
  echo "discount=100 total=$quantity"
  exit 0
fi
echo "discount=0 total=$quantity"
