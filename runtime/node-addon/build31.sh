#!/usr/bin/env bash
# Builds fhe31.node: the bgv31 Rust backend (static library) behind an N-API shim.
set -euo pipefail
cd "$(dirname "$0")"
# Separate target dir per feature set so builds with different parameters do not overwrite each other.
TD="target/${BGV_FEATURES:-default}${FHE_CPU:+-$FHE_CPU}"
# FHE_CPU: the target CPU (native by default; x86-64-v3 = any AVX2 x86 server, e.g. for a container image)
(cd ../bgv31 && RUSTFLAGS="-C target-cpu=${FHE_CPU:-native}" cargo build --release --offline --target-dir "$TD" ${BGV_FEATURES:+--features "$BGV_FEATURES"})
LIB="../bgv31/$TD/release/libbgv31.a"
NODE_INC="$(dirname "$(dirname "$(readlink -f "$(command -v node)")")")/include/node"
g++ -std=c++17 -O2 -fPIC -shared -I"$NODE_INC" fhe31.cc "$LIB" -o "${OUT:-fhe31.node}" -Wl,-Bsymbolic -Wl,--gc-sections -lpthread -ldl
