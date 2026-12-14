# Roadmap toward near-native general FHE (updated 2026-12-14)

## Measured position (this machine, 1 core, vs warmed plain Node.js for-loops; corrected 2026-12-14)
| Program feature | Today | Gap to ≤ 10× | Door |
|---|---|---|---|
| **Sum, add, encrypted·encrypted dot (bgv31 + Node addon, results to key holder)** | **4–9× (measured end-to-end from JS, verified)** | **done** | — |
| Sums and dot products via OpenFHE | ≈ 27–85× | — | superseded by bgv31 |
| Encrypted · encrypted dot products (lazy relin, tuned) | ≈ 12× streaming, 30–70× total | ≈ 1.2–7× | engineering (tuned key switch) |
| Elementwise encrypted × encrypted (bgv31, degree-2 output to key holder) | **≈ 13×** (measured from JS) |
| x·y·z (relin-free degree 3, bgv31) | ≈ 34× (est. from kernel timings) | | fused per-degree kernels |
| Elementwise encrypted × encrypted with relin (server keeps result) | ≈ 60× (tuned) | ≈ 4× | engineering + compiler (lazy relin) |
| Polynomial / multiplicative chains (PS-tree, compiler) | CPU boot ≈ 10⁴–10⁵; GPU boot (0.3 µs/slot, published) ≈ 10–50× | CPU 10³; **GPU ≈ 1–5×** | **2** on CPU; GPU path is engineering |
| Data-dependent branches and comparisons | **≈ 150× server-side with one-hot radix digits** (min(x, C) on 12-bit x: 26 ms per 16384, note 15); ≈ 10⁴× with a single wide LUT; a whole scoring program end to end ≈ 10³× | ≈ 15× | client one-hot digit encoding + digitwise thresholds (engineering); door 2 for computed values |
| Random memory access (heap) | ≈ 10⁵ at 2^20 | 10⁴ | **3** (sublinear oblivious access) |

**Streaming linear ops are bandwidth-bound:** the floor is ciphertext expansion (free-noise note 08). The shared-mask format (k = 4) measured add at ≈ 5× vs Node.


## Status snapshot (2026-12-14, end of day)
- **Near-native today (single user, results to the key holder, one core, vs warmed Node loops, verified):**
  - sum 0.9×, encrypted·encrypted dot 1.9×, add 2.0×, elementwise mul 1.7×, fused affine 1.6–1.9× (ℓ = 2, 2^22; later 2026-12-14);
  - **vs optimized C (-O3, AVX2), every basic op is under 10×:** sum 4.9×, dot 7.7×, add 5.4×, mul 6.7×, fused affine 6.2–7.2×. The floor is the ciphertext expansion, ≈ 4–6×. The biggest single lever was memory, not arithmetic: page faults on fresh output buffers, fixed by a huge-page pool allocator (`bgv31/src/pool.rs`);
  - encrypted linear regression via sufficient statistics (CRT, exact) 8.5×;
  - range/filter queries via encoding-side indicators ≈ 3×;
  - 2^60 totals via CRT;
  - HTTP client/server with seeded uploads.
- **Server-side depth, client offline (new 2026-12-14, leveled BGV in the addon: `lContext`/`lMul`/`lDot`/`lDotPlain`; note 13):**
  - a 2-layer encrypted network runs over 16384 inputs at about 4× plain JS, exact (`examples/leveled_mlp.js`);
  - a lazy-relin dot costs about 13 ns per encrypted product at L = 3, and a plaintext-weight dot about 5 ns per term;
  - a lone relinearized product costs 150–740 ns/slot (L = 3–10);
  - the NTT is already near AVX2 peak; grouped digits (done) gave about 1.2–1.5× on relin and 2.5–4× smaller keys;
  - **the leveled compiler (`node-addon/leveled.js`)** turns ordinary JS functions into unattended encrypted plans. It supports arithmetic, `lut` on small domains (comparisons, ReLU), `select` and `sum`; it picks L from the depth; and the plans also run over HTTP (`/leveled/keys`, `/leveled/run`);
  - **logic costs:** comparison plus select is about 4 µs per element (about 4·10³× native), a total is about 30–60 ms per 16384-slot block, and a degree-13 table is about 50 ms per block at L = 7.
- **Deep programs, single online user:** client-aided refresh with planner support and an HTTP protocol. Refresh costs 135 ns per element; worth it only when refreshed state ≪ data (note 11).
- **Moderate:** relin-free polynomial degree ≤ 6 (ℓ = 5): ≈ 40× with the generic kernel, ≈ 12× modeled with fused kernels.
- **Far:** server-side state reuse beyond degree 6 (relin + refresh); data-dependent branches (comparison ≈ 10⁴× a native branch); random memory access.
- **Theory:** door 1 (noise-free ×) is equivalent to an efficient Verheul / FAPI map at composite order with hidden factors. 20 candidate families are dead; it remains open.

- **Ordinary JS → encrypted programs (new 2026-12-14, note 15):**
  - `compileJS` (acorn operator rewrite, range tracking, lazy single-value tables, case splits) on segmented leveled plans with client refresh;
  - inputs declared `{ digits: [lo, hi] }` travel as one-hot base-16 digits;
  - `min(income · risk(age), 4500)` costs 98 ms per 16384 rows end to end (server ≈ 40 ms), exact, also over HTTP;
  - fresh uploads are seed-compressed (BGS1).

## Ranked next steps
1. **Engineering track (reachable; basic ops met the target and server-side depth landed 2026-12-14; next: rotations for in-ciphertext reductions, grouped key-switching digits, and a planner that picks leveled vs refresh per segment; note 13):** a purpose-built BGV runtime from the measured kernels (lazy relinearization, 31-bit RNS, hoisting) plus a compiler that schedules relinearization and vectorizes loops. Target: arithmetic workloads at ≤ 10–20× vs Node.
2. **Door 2 research:** a refresh or selector conversion ≥ 100× cheaper than today's CKKS bootstrapping (12 s per 4096 slots measured). Candidates: batched LWE refresh with small q (note 02), StC-first and small-ℓ variants (measured 2×), and new ideas.
3. **Door 1 research (noise-free ×):** equivalent to a self-bilinear map or a Verheul isomorphism at composite order (notes 03, 16, 19). Open even under iO. 19 candidate families checked; none survives.
4. **Door 3 research:** sublinear oblivious access. The fixed-T HPN candidate is broken (door3/01); random-subset permuted puzzles are open. Interactive ORAM is no better than a scan at 2^20.
5. **Deployment path for the goal (AWS):** a GPU instance running full-slot CKKS/BGV bootstrapping makes refresh ≈ 0.3 µs/slot. Together with lazy relinearization and the PS-tree passes, arithmetic code lands near the 10× rung. Branches and memory remain the open doors.
6. **Milestone design:** client-aided refresh (≈ 10³× cheaper, needs an online key holder) can serve as an interim "real-time" product.
