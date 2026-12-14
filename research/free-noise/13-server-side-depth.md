# Server-side depth: relinearization and modulus switching (measured)

*2026-12-14. Code: `runtime/bgv31/src/leveled.rs`. Tests: `relin_and_mod_switch_exact`, `deep_squaring_chain`.*

**Why both are needed.** In the relin-free runtime, ciphertext degree grows with each product and noise multiplies: a degree-d program needs about d − 1 limbs. Relinearization alone keeps ciphertexts at two parts but does **not** add depth, because noise still multiplies. Modulus switching is what turns noise B² back into about B after each product. Leveled BGV needs both.

## Construction
Moduli: L ciphertext limbs q₀ > … > q_{L−1} (31-bit, NTT-friendly) plus a special prime P used only during key switching.

**Relinearization: hybrid key switching, one digit per RNS limb.**
1. Digit i is [c₂]_{qᵢ}, as coefficients.
2. The key holder generates evkᵢ = (bᵢ, aᵢ) over the L + 1 moduli, with bᵢ + aᵢ s = t eᵢ + P·s²·gᵢ, where gᵢ ≡ 1 (mod qᵢ) and ≡ 0 (mod the other qⱼ). Because evk entries are per limb, the same key works at every level: drop the limbs that are gone.
3. The server computes Σ dᵢ·evkᵢ, then divides by P.

**Mod switch:** drop the last limb, dividing by q_k.

**Both divisions use the BGV correction.** Let δ = t·[t⁻¹x]_d, so δ ≡ x (mod d) and δ ≡ 0 (mod t). Then (x − δ)/d is exact, and the plaintext survives. The two cases differ in one respect:
- For the P division, the factor P cancels: the evk carries P·s².
- For mod switching, the message picks up a factor q_k⁻¹ (mod t). The ciphertext tracks it (`fac`), and decryption removes it.

## Results
**Correctness, all exact:**
- With L = 8 limbs, the server squares 7 times in a row (x^128), with a relinearization and a mod switch after every product. Every intermediate level decrypts exactly.
- The 3-part product, the relinearized product and the mod-switched product all decrypt exactly.

**Cost per slot, one core, this machine (i7-9750H, AVX2; NTT 3.0 ns per coefficient):**

| L | tensor | relin | mod switch | one relinearized product + switch |
|---|---|---|---|---|
| 3 | 28.5 ns | 208 ns | 82 ns | ≈ 320 ns |
| 6 | 48 ns | 513 ns | 126 ns | ≈ 690 ns |
| 10 | 80 ns | 1017 ns | 243 ns | ≈ 1.3 µs |

These are division-free Montgomery kernels, but not yet fused: about 80 memory passes per relinearization around ≈ L² + 3L + 2 NTTs. A fully fused, NTT-bound version would be about 2–3× faster.

**After fusing and AVX2 kernels (same day).** Changes:
- 1/N is folded into the evaluation key and the δ constants, which saves passes;
- an AVX2 multiply-accumulate against the evaluation key (u64 accumulators);
- AVX2 reduction of the accumulators;
- an AVX2 Shoup kernel for the mod-down combination.

| L | tensor | relin | mod switch | product + switch |
|---|---|---|---|---|
| 3 | 24 ns | **100 ns** | **26 ns** | **≈ 150 ns** (was 320) |
| 6 | 49 ns | 264 ns | 49 ns | ≈ 360 ns |
| 10 | 108 ns | 556 ns | 79 ns | ≈ 740 ns |

x^8 by three switched squarings from L = 6 takes 763 ns per slot with relinearization, against 1134 relin-free.

## What this means for the goal
- **Server-side nonlinear depth costs about 10² ns per slot per level:** roughly 300× a native multiply at L = 3 after the fused kernels (600× unfused), and worse at higher levels because relin is ≈ L². This is door-2 territory, the gap the roadmap names.
- **Comparisons:**
  - OpenFHE's BGV multiply measured earlier at ≈ 1.1 µs per slot; this is ≈ 3.6× better at L = 3, unoptimized.
  - Client-aided refresh is 135 ns per element of client time per refresh, which covers two levels at default capacity. That makes it ≈ 2× cheaper per level than server-side relin + mod switch, but it needs the key holder online.
- **The runtime now has three tiers:**
  - relin-free arithmetic at 1–2× JS;
  - client-aided depth;
  - fully server-side depth at ≈ 0.3–1.3 µs per slot per level.

  A planner can choose per program.
- **Next:**
  - fuse the passes (lift + NTT + accumulate, fold N⁻¹ into constants);
  - lazy relinearization, so sums of products relinearize once;
  - wire `LCt` into the C ABI and the tracer (choosing per node between mod switch, client refresh and relin-free).

## Negative result: mod switching without relinearization (2026-12-14)
**Idea.** Keep the relin-free ciphertexts (no evaluation key, the single-user model) and manage noise with mod switching alone, hoping each product costs one limb whatever its degree.

**It doesn't help.** Switching a k-part ciphertext adds rounding noise δ_k·s^k / q to the decryption, and ‖s^k‖ grows like N^{k/2}. For x^8 that is ≈ 2^50 or more. Measured (test `relin_free_with_mod_switch`, bench `leveled_bench`):
- x^8 by three switched squarings fails at 4 limbs and passes at 6. Plain relin-free x^8 needs about 7 limbs, so the limb saving is small.
- Cost is no better than the relinearized path: x^8 from L = 6 takes 1400 vs 1441 ns per slot. From L = 10 it's 2853 vs 3814.

**Why relinearization matters for depth:** it keeps the parts at 2, so mod-switch noise stays at about t·‖s‖.

## Where leveled mode stands (2026-12-14, after wiring it into the addon)
- **The NTT is not the lever.** tfhe-ntt runs at about 3 ns/coef at N = 2^14 (49 µs per transform). Counting instructions puts that near the AVX2 throughput limit for 32-bit primes: about 114k butterflies at 8 lanes, with each Shoup product split into even and odd `mul_epu32`. A hand-written NTT would gain little. The only levers left are fewer NTTs (grouped digits: about 1.5× at L = 6, from 56 to 36 NTTs per relin) and fewer relinearizations (lazy relin, one per dot product rather than one per product).
- **Compute comparison, per slot:**

| route | cost |
|---|---|
| refresh by the client (decrypt + encrypt) | ≈ 120 ns |
| leveled product + switch, L = 3 | ≈ 150 ns |
| leveled product + switch, L = 6 | ≈ 340 ns |
| leveled product + switch, L = 10 | ≈ 740 ns |

  So a client refresh is *cheaper in compute* than server-side key switching. Leveled mode doesn't buy speed. It buys **autonomy**: the server can go deep with the client offline, which is the deployed-Node-app case.
- **What the planner should do:** stay in the non-leveled mode, at about 3.6 ns/slot per product, while the noise budget allows; use client refresh when the client is online; use leveled segments only for depth that must run unattended.

## Lazy relinearization (`dot`), 2026-12-14
Σ xᵢ yᵢ accumulates the 3-part tensor products in u64 Montgomery accumulators (the AVX2 `mac2` kernel; the final reduction uses R³ to undo the Montgomery factor), followed by one relin and one switch. 16-term dot, per slot:

| L | lazy | relin per product | speed-up |
|---|---|---|---|
| 3 | 213 ns | 2382 ns | 11× |
| 6 | 470 ns | 5532 ns | 12× |
| 10 | 906 ns | 12499 ns | 14× |

At L = 3 that is about 13 ns per encrypted product, inside a dot. Linear algebra (matrix × vector, which is most of ML inference) gets server-side depth at roughly a few tens of times native, not hundreds.

## Rotations and server-side totals, 2026-12-14
Relin is now a general hybrid key switch. Galois keys switch s(X^g) to s.
- **Automorphisms on NTT form are slot permutations.** Each map is read off the NTT of the monomial X, whose values are the evaluation points and are distinct by construction. Random polynomials collide with probability N²/q ≈ 1/8, which an early version hit.
- **`sum_slots`** doubles over ⟨3⟩ × ⟨−1⟩, 13 + 1 key switches. The Galois group acts transitively on the slots, so the result doesn't depend on the slot order.

Cost: 30 ms per ciphertext at L = 3 and 67 ms at L = 6, against about 1 µs for summing 16384 numbers natively. A total is still far from native (≈ 10⁴×). It is cheap only when amortized over a lot of work per ciphertext, or avoided by keeping data batched across ciphertexts, as the MLP example does.

## Server-side logic: polynomials and lookup tables, 2026-12-14
`poly` builds powers by a balanced product tree, then forms one scalar combination. Each power's message factor Fᵢ folds into its scalar cᵢ·F/Fᵢ, so mixed factors cost nothing. `lut` interpolates over Z_t.
- **Example:** `a > b ? a − b : 3b` on 3-bit inputs, exact, 8 µs per element at L = 8, about 10⁴× native.
- **The cost is the 13 relinearized products of the degree-14 table.** Paterson–Stockmeyer would need about 2√d ≈ 8 non-scalar products, roughly a 1.6× gain. Logic stays the far rung: door 2 territory.
- **Bug found while building it:** negating by t − 1 is correct mod t but multiplies the noise by 2^16. Scalars must be centered.

**Paterson–Stockmeyer with a lazy-relin giant step (same day).**
- p = Σⱼ qⱼ(x)·yʲ with y = xᵏ. The qⱼ are scalar combinations with factor corrections folded in, and Σ qⱼ·yʲ is one `dot`. Degree 14 now needs 6 relins, down from 13.
- **The `dot` fix this needed:** target the *product* factor. In each pair, the operand above the bottom level absorbs the factor correction for free. Per-side targets forced a short-pair scaling at the bottom level, which overflowed for degree 20.
- Exact for every degree 0–20 with random coefficients.
- The comparison example went from 8.0 to 4.0 µs per element (PS, then L = 8 → 7).

## Grouped key-switching digits, 2026-12-14
- **Design.** α = min(L, 14 − L) special primes make up P, and the digits are groups of α primes. The cap keeps 31·(L + α) ≤ 434 bits, inside the 438-bit bound for 128-bit security at N = 2^14.
- **Mod-up and mod-down use approximate basis conversion, which BGV tolerates:**
  - the mod-up overflow u·Q_g vanishes because the gadget is ≡ 0 mod every prime outside the group;
  - the mod-down overflow v·P becomes t·v, a multiple of t, so it adds noise and leaves the message alone.
- **Kernels:** AVX2 `mac_c` (accumulate y·c for a broadcast constant) and `scale_vec` (Shoup).
- **Result, honestly:**
  - relin is about 1.2–1.5× faster, more at high L (L = 10: 556 → about 400 ns/slot);
  - the end-to-end examples didn't move measurably: the α² basis-conversion work eats much of the NTT saving;
  - the clear win is **key size**:

| | evk | Galois keys |
|---|---|---|
| L = 4 | 2.5 → 1.0 MiB | 14 MiB |
| L = 7 | ≈ 7 → 1.8 MiB | 24.5 MiB |
| L = 10 | 5.3 MiB | 73.5 MiB |

- The evaluation-key format is now BGE2 (it carries α).
- Also fixed: `dot` and `dot_plain` cloned every operand already at the right level (now `Cow`).

**Profile of the degree-13 sign LUT at L = 7 (same day):**
- Total 43–51 ms, spread across baby powers (12 ms), scalar combinations (6), giant powers (14), the lazy dot (13) and the final step (3). One `mul_sw` is about 6.5 ms: relin 4 ms (about 2 ms of it NTTs), tensor 0.9, switch 0.85.
- Sweeping α ∈ {2, 3, 4, 5, 7} changes nothing measurable: relin stays at about 4 ms. The rest of the relin time is accumulator memory traffic and conversions, spread thin.
- Constant `add_plain` now skips its transforms (`add_const`): 4.4 → 4.1 µs per element in the comparison example.
- **Conclusion:** leveled logic costs about 4·10³× native. That is a structural cost of RLWE products, not a micro-optimization gap. Door 2 remains the lever for logic.

## Merged mod-down, centered conversion, threads (2026-12-14)
- **Merged mod-down.** After a product, `relin_sw` divides the key-switch output (plus P·c) by P·q_last in a single basis conversion. Before, it ran `mod_down_p` and then a separate `mod_switch`. This removes the switch's 2(l−1)+2 NTTs.
  - Measured (one core): relin plus switch costs what relin alone did (L=3: 2.0 ms against 2.1 + 0.4; L=5: 3.4 against 3.3 + 0.8; L=8: 6.5 against 6.3 + 1.3). That is **15–20% off each product**.
- **Negative result first: the uncentered conversion breaks at depth.** The conversion gives r̃ in [0, (α+1)·D), and the rounding term t·r̃/D then carries a bias up to t·(α+1). A later centered switch divides that bias away, but when this division is the last one, it stays. Fresh-ciphertext noise looked identical, yet a degree-18 polynomial failed deterministically.
  - **Fix:** v = round(Σ r_d/d) in f64 per coefficient, as in HPS exact conversion, subtracted as v·D before the forward NTT. It costs one scalar MAC per limb, and noise matches the separate path exactly (log2 |phase| 23.0 against 23.0).
- **Threads** (`FHE_THREADS`, rayon, default 1): limbs in parallel in key switching, conversion, dot tensors and scalar combinations. Relin at L=5 takes 3.4 ms on 1 thread and 1.8 ms on 4. Whole programs gain little (24-bit compare: 12.9 µs per element on 1 thread, 10.9 on 4), because each op is only a few limbs and about 1 ms. Parallelism has to come **across** independent ops and blocks instead: async native calls, or batched entry points.
- **Where a compare's time goes** (per 16384-element block, L=5): 15 dots 82 ms, 120 scalar combinations 59 ms (now fewer: a lone-1 table row is the indicator itself), input deserialization 47 ms, 11 products 42 ms.

## Concurrency, and the first workload under 10× (2026-12-14)
- **Async native ops.** Products, dots, plaintext dots, scalar combinations, tables, slot sums and deserialization each have a Promise variant that runs on the libuv pool.
  - `LServer` evaluates each node as a generator that yields batches of heavy calls. `run` answers each batch synchronously; `runAsync` runs batches concurrently, and independent nodes overlap.
  - rayon is used only when `FHE_THREADS` > 1. A 1-thread rayon pool would serialize all the concurrent callers.
- **24-bit compare** (one-hot digits, per 16384 elements): 13.4 µs per element with `run`, 6.0 µs on 4 threads, 5.4 µs on 12. The sequential merge chain caps the speedup.
- **8 → 8 → 4 MLP with square activation**, 16384 inferences, exact, against a **warmed** single-threaded JS loop (2.9–3.0 ms):

| pool threads | encrypted | ratio to JS |
|---|---|---|
| 1 | 35–38 ms | 12× |
| 4 | 13.9–14.5 ms | **4.6–4.9×** |
| 8 | 13.2 ms | 4.5× |

  An earlier note compared against an unwarmed loop (9–10 ms). That comparison flattered nothing, but it was wrong; this one replaces it.
- **Honest framing.** Below 10× holds for arithmetic-dense, SIMD-packed integer work, and only when FHE gets 4 cores against JS's 1. On equal cores it is about 12×. Logic (comparisons) remains 10³–10⁴×.

## Relinearization elision, and cheap-op overheads (2026-12-14)
- **Elision.** In the single-user model the key holder decrypts with s², so a product whose value flows only through linear ops (add, sub, scale, constant add, scalar combination) into results stays 3-part: no key switch at all (`lMulRaw`, chosen by the compiler).
  - **Constraint, from the earlier negative result:** a 3-part ciphertext must never be switched into the last 31-bit limb, where the rounding noise is about t·r·s². The Rust code now refuses such a switch loudly. The compiler elides a product only when it and all its linear consumers stay at level ≥ 2, and it adds one level when that unlocks enough elisions.
  - Measured on the scalar-weight 8 → 8 → 4 network: L goes from 4 to 5, all 8 relins disappear, and one-thread CPU drops only 37.6 → 34.4 ms (−8%). The extra level costs most of the gain. Elision is worth more when outputs already sit at level ≥ 2.
- **Cheap ops were not cheap** (L=5, per ciphertext):
  - add: 0.54 → 0.21 ms (no clones when already aligned; branch-free `min(s, s−q)` vectorizes);
  - deserialize: 0.40 → 0.135 ms (bulk conversion);
  - serialize: 0.47 → 0.36 ms (the rest is the N-API buffer copy).
