# fully-homomorphic-encryption

Research toward general-purpose FHE that runs near native speed on a commodity CPU: write an ordinary app, deploy it, and it computes on encrypted data.

## Layout
- [research/noise-free/](research/noise-free/): the search for FHE without noise (barrier theorems, candidate schemes, attacks). The report is at [research/noise-free/report/noise-free-fhe-report.pdf](research/noise-free/report/noise-free-fhe-report.pdf).
- [research/free-noise/](research/free-noise/): making noise management cheap. Refresh cost models, measurements on real hardware, and the runtime sketch.
- [research/door3/](research/door3/): oblivious memory (doubly-efficient PIR), with attacks on candidates.
- [baseline/](baseline/): TFHE-rs timing baseline.
- [book/](book/): learning notes.

Benchmarks use local clones of TFHE-rs and OpenFHE in `external/`, which is not committed. See each crate's Cargo.toml or CMakeLists for the exact versions.

Licensed under the [MIT License](LICENSE).
