# fully-homomorphic-encryption

Research toward general-purpose FHE that runs near native speed on a commodity CPU: write an ordinary app, deploy it, and it computes on encrypted data.

## Layout
- [research/noise-free/](research/noise-free/): the search for FHE without noise (barrier theorems, candidate schemes, attacks). The report is at [research/noise-free/report/noise-free-fhe-report.pdf](research/noise-free/report/noise-free-fhe-report.pdf).
- [research/free-noise/](research/free-noise/): making noise management cheap. Refresh cost models, measurements on real hardware, and the runtime sketch.
- [runtime/](runtime/): **a working encrypted-computation runtime for Node.js.** It has its own RNS-BGV backend in Rust (`bgv31`), an N-API addon, a Client/Server JS API, a tracing compiler and a keyless HTTP server. Measured on one core against warmed JS loops: encrypted sum 1.1×, dot 2.0×, add 5.7×, multiply 8.8–9.6× (two limbs, n = 2^22). See [runtime/README.md](runtime/README.md).
- [research/ROADMAP.md](research/ROADMAP.md): where things stand and what's next.
- [research/door3/](research/door3/): oblivious memory (doubly-efficient PIR), with attacks on candidates.
- [baseline/](baseline/): TFHE-rs timing baseline.
- [book/](book/): learning notes.

Benchmarks use local clones of TFHE-rs and OpenFHE in `external/`, which is not committed. See each crate's Cargo.toml or CMakeLists for the exact versions.

Licensed under the [MIT License](LICENSE).
