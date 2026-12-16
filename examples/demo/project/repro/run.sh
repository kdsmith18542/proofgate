#!/bin/sh
# Reproducer for the demo claim: a negative quantity must be rejected.
# Before the fix it exits 1 (vulnerable signal); after the fix it exits 0.
output="$(sh ./coupon/checkout.sh -1 2>&1)"
status=$?

if [ "$status" -eq 0 ] && printf '%s\n' "$output" | grep -q 'total=-'; then
  echo "VULNERABLE: negative quantity was accepted: $output"
  exit 1
fi
echo "PASS: negative quantity was rejected"
exit 0
