# Cost floors: what "near-native" requires of any FHE, noise-free or not

*Research log, 2026-12-14. Ties the noise-free work back to the original goal: slowdown ≤ 10× for one request on a commodity CPU.*

## Per-operation floor for scalar (sequential) code
A sequential program does one plaintext operation at a time: a 64-bit add costs about 1 cycle natively. Under FHE, each such operation is at least one ciphertext operation on a ciphertext of S bits.

| Shape | Ciphertext size S per plaintext word | Cost per op | Slowdown floor |
|---|---|---|---|
| Route B′ (door 1, factoring-type; plaintext = word in Z_{q₂}) | about 3072 bits (one group element) | one group op ≈ one 3072-bit modular multiplication ≈ 10³–10⁴ cycles; AND/MUL via the self-bilinear map, at least that | **≈ 10³–10⁴** (real-time rung, not near-native) |
| Ideal deterministic 128-bit gate ("obfuscated gate in a block cipher's cost") | 128 bits per *bit*, or per word if the plaintext is a word | ≥ a few nonlinear rounds ≈ 10²+ cycles | ≈ 10² per op (bit-level code pays ×64 more) |
| TFHE today | ≈ 10⁴ bits per 2-bit block | ≈ 10⁷ cycles per PBS | ≈ 10⁸–10⁹ for word ops |
| Packed RLWE (BGV/CKKS), N slots | ≈ 2N·log q bits for N words: **constant expansion** | O(N log N) per op over N slots: **O(log N) per slot** | ≈ 10–100× *amortized*, but only with N independent data items |

**Takeaway.** For *scalar* sequential code, any scheme whose ciphertexts are ≥ λ-bit cryptographic objects pays at least about λ/(word size) times "cycles per nonlinear mixing step" per operation. Realistically that is ≥ 10² even with an ideal noise-free gate. **Near-native (≤ 10×) is reachable only by amortizing over parallel data (SIMD packing)**, where expansion is constant and per-slot cost is polylogarithmic.

## What this means for the research program
1. Door 1 (noise-free, factoring-type) would reach the **real-time rung (≈ 10³)**, a 10⁵–10⁶ improvement over TFHE for word arithmetic. That alone would be historic, and it remains the main noise-free target.
2. **Near-native needs a *packed* noise-free (or non-accumulating-noise) scheme**: constant expansion, plaintext = vector of many words, operations native per slot. The noise-free analogue would be a hidden-structure ring R ≅ ∏ Z_{q₂} (many slots) with a compact encoding of size O(slots · word), so the hidden part is amortized across slots. Theorems 10–13 still apply slot-wise, and the funnel still ends at door 1, but with an extra **rate requirement**.
3. For single-request latency on sequential code (a typical Node app), compilers must also extract data parallelism (vectorize across loop iterations, batch independent operations) to use packing. That is outside cryptography but needed for the end goal.

## Revised ladder (for the parked metric)

| Rung | Slowdown | Plausible source |
|---|---|---|
| 1 | 10⁶ | TFHE with better parameters and multicore PBS |
| 2 | 10⁴–10³ | door 1 (noise-free, factoring-type), or SIMD-packed RLWE with cheap bootstrapping |
| 3 | 10² | packed schemes plus compiler vectorization |
| 4 | 10 | packed **noise-free / non-accumulating** scheme with constant expansion plus compiler support (open) |
