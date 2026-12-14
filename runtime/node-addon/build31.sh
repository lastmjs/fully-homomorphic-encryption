#!/usr/bin/env bash
# Builds fhe31.node: the bgv31 Rust backend (static library) behind an N-API shim.
set -euo pipefail
cd "$(dirname "$0")"
(cd ../bgv31 && RUSTFLAGS="-C target-cpu=native" cargo build --release --offline ${BGV_FEATURES:+--features "$BGV_FEATURES"})
NODE_INC="$(dirname "$(dirname "$(readlink -f "$(command -v node)")")")/include/node"
g++ -std=c++17 -O2 -fPIC -shared -I"$NODE_INC" fhe31.cc ../bgv31/target/release/libbgv31.a -o fhe31.node -lpthread -ldl
