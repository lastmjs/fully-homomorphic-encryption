#!/usr/bin/env bash
# Builds fhe.node against the in-tree OpenFHE build (external/openfhe-development).
set -euo pipefail
cd "$(dirname "$0")"
O="$HOME/development/fully-homomorphic-encryption/external/openfhe-development"
NODE_INC="$(dirname "$(dirname "$(readlink -f "$(command -v node)")")")/include/node"
g++ -std=c++17 -O3 -fPIC -shared -DMATHBACKEND=4 -DNODE_GYP_MODULE_NAME=fhe -fopenmp \
  -I"$NODE_INC" -I"$O/src/pke/include" -I"$O/src/core/include" -I"$O/src/binfhe/include" -I"$O/build/src/core" -I"$O/third-party/cereal/include" \
  fhe.cc -o fhe.node -L"$O/build/lib" -Wl,-rpath,"$O/build/lib" -lOPENFHEpke -lOPENFHEbinfhe -lOPENFHEcore
