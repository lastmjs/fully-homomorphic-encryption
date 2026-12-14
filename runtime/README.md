# Runtime: encrypted computation from Node.js

Two Node.js N-API addons. They have the same API shape, except that `fhe31` returns `sum` and `dot` results through `decryptTotal`.

| Addon | Backend | Build |
|---|---|---|
| `node-addon/fhe.node` | OpenFHE BGV (public-key; relin + rotations on the server) | `node-addon/build.sh` (needs the in-tree OpenFHE build) |
| `node-addon/fhe31.node` | **`bgv31/`**: own secret-key RNS-BGV, fused kernels | `node-addon/build31.sh` (Rust, offline) |

## bgv31 parameters
- N = 2^14, t = 65537 (16,384 SIMD slots), three 31-bit NTT primes (logQ ≈ 93).
- Ternary secret, centered-binomial errors (σ ≈ 3.24), uniform masks from the OS CSPRNG (`getrandom`).
- logQ = 93 is far below the HE-standard 128-bit bound for N = 2^14 (logQ ≤ 438). There is no key-switching key, so nothing else counts toward Q.
- **Model: single user.** The key holder encrypts and decrypts. The server runs `add`, `sum` and `dot` without the key.
- `sum` and `dot` return a ciphertext whose slots sum to the answer: degree 2 for `dot`, with no relinearization. The key holder finishes the job with `decryptTotal` (decrypt using s and s², then add the slots). This is exact and needs no evaluation keys at all.
- Tests: `cargo test --release --offline` in `bgv31/` (round trip, add, sum, dot over multiple blocks with a partial last block).

## Measured (one core, this machine; JS baselines are warmed for-loops, `demo31.js`)
| Workload | n = 2^20 | n = 2^22 |
|---|---|---|
| encrypted sum | **5.9×** Node | **5.5×** |
| encrypted · encrypted dot product | **5.4×** | **4.1×** |
| encrypted + encrypted (elementwise) | **8.8×** | **8.4×** |

All results are verified equal to the plain-JS results (mod t).

**Scope (honest).**
- Linear aggregation and one multiplicative level, with results returned to the key holder.
- Client-side encryption costs ≈ 125 ns per element and isn't counted in the ratios.
- Feeding a dot-product result into further server computation would need relinearization and rotations (≈ 20 ms fixed per result, estimated).
- Deeper multiplication, comparisons and memory access are not covered (see `research/ROADMAP.md`).
