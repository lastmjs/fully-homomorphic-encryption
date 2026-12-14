#!/usr/bin/env bash
# Runs every example and fails on any mismatch. Assumes fhe31.node (default build) and fhe31_l4.node exist.
set -u; cd "$(dirname "$0")/examples"; fail=0
run() { out=$(env FHE_URL=${FHE_URL:-} node "$@" 2>&1); code=$?
  if [ $code -ne 0 ] || grep -qE "^FAIL|MISMATCH|correct=false|exact=false|ACCEPTED|got .* want" <<<"$out"; then echo "FAIL $*"; echo "$out" | head -5; fail=1; else echo "ok   $*"; fi; }
run api_demo.js; run trace_demo.js; run client_server.js 14; run range_query.js 14; run digit_compare.js 12
run refresh_demo.js 14; run ../tests/noise_planner.js; run ../tests/leveled.js; run ../tests/leveled_compiler.js; run ../tests/segmented.js; run ../tests/jsfront.js; run ../tests/masked.js; run ../tests/jsfuzz.js; WIDE=1 SEED=5 COUNT=10 run ../tests/jsfuzz.js; run leveled_mlp.js; run leveled_compare.js; run onehot_compare.js
DD=$(mktemp -d); chmod 700 "$DD"; DATA_DIR=$DD PORT=18099 node server.js >/dev/null 2>&1 & SRV=$!; sleep 1
FHE_URL=http://127.0.0.1:18099 run deep_client.js 13; FHE_URL=http://127.0.0.1:18099 run client.js 13; FHE_URL=http://127.0.0.1:18099 run store_client.js 13; FHE_URL=http://127.0.0.1:18099 run ../tests/protocol.js; FHE_URL=http://127.0.0.1:18099 run leveled_client.js; FHE_URL=http://127.0.0.1:18099 run js_app.js; MASKED=1 FHE_URL=http://127.0.0.1:18099 run js_app.js; PACKED=1 ROWS=3 FHE_URL=http://127.0.0.1:18099 run js_app.js; MASKED=1 PACKED=1 ROWS=1 FHE_URL=http://127.0.0.1:18099 run js_app.js
kill $SRV 2>/dev/null; wait $SRV 2>/dev/null; rm -rf "$DD"
exit $fail
