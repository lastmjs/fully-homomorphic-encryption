#!/usr/bin/env bash
# Runs every example and fails on any mismatch. Assumes fhe31.node (default build) and fhe31_l4.node exist.
set -u; cd "$(dirname "$0")/examples"; fail=0
run() { out=$(node "$@" 2>&1); code=$?
  if [ $code -ne 0 ] || grep -qE "MISMATCH|correct=false|ACCEPTED|got .* want" <<<"$out"; then echo "FAIL $*"; echo "$out" | head -5; fail=1; else echo "ok   $*"; fi; }
run api_demo.js; run trace_demo.js; run client_server.js 14; run range_query.js 14; run digit_compare.js 12
exit $fail
