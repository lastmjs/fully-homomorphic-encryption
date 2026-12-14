# Door 2: what a packed refresh must cost for near-native

*Research log, 2026-12-14. Companion to noise-free note 14. Numbers marked (est.) are order-of-magnitude estimates to be replaced by measurements.*

## The accounting identity
For a packed scheme with S slots, L multiplicative levels between refreshes, and a workload doing about k ops per slot per level:

  slowdown ≈ [ c_op + c_refresh / (k·L) ] / c_native,

where:
- c_op is the amortized per-slot cost of one homomorphic op, about O(log N) word operations plus key-switching for multiplications;
- c_refresh is the amortized per-slot cost of one bootstrap;
- c_native is about 1 cycle.

**Near-native (≤ 10×) needs both c_op ≲ 10 cycles and c_refresh/(kL) ≲ 10 cycles.**

## Where today's packed schemes sit (est.)

| Quantity | Typical CPU figure (single core) | Per slot |
|---|---|---|
| CKKS/BGV ring dimension N = 2^16, S = 2^15 slots | — | — |
| Homomorphic add | ≈ 1 ms per ciphertext | ≈ 30 ns ≈ 100 cycles |
| Multiplication + relinearization | ≈ 10–50 ms | ≈ 0.3–1.5 µs ≈ 10³ cycles |
| Bootstrap (full slots) | ≈ 10–60 s | ≈ 0.3–2 ms per slot |
| Levels left after bootstrap | ≈ 10–20 | — |

**So:**
- c_op(mul) ≈ 10³ cycles: about 100× too slow for near-native.
- c_refresh/(kL) ≈ (10⁶ cycles) / (k·15) ≈ 10⁴–10⁵ cycles for k ≈ 1: about 1000× too slow.

**Packed FHE today ≈ 10³–10⁴ slowdown on data-parallel work, with the refresh dominating.**

## Targets for door 2
1. **Refresh (dominant):** cut amortized per-slot bootstrap cost by about 10³. Known levers:
   - sparse-secret encapsulation;
   - bootstrapping in a smaller ring (ring switching / "thin" bootstrapping);
   - fewer rotations (baby-step giant-step in CoeffToSlot);
   - smaller RNS limb counts;
   - more levels per bootstrap (raising L means modulus growth and a bigger N, a trade-off).
   - **The theoretical question: is there a refresh whose per-slot cost is O(polylog N) word operations with small constants, rather than O(N log N · limbs · rotations / S)?**
2. **Multiplication:** key-switching dominates c_op(mul). Hybrid key-switching and gadget choices trade memory for speed.
3. **Workload side:** k (independent ops per slot per level) is set by the compiler's ability to vectorize sequential code, which lies outside cryptography.

## Measurement plan
- Measure TFHE PBS on this CPU: the scalar baseline, building now through the capped wrapper.
- Then measure CKKS/BGV packed ops and bootstrap with an open library (OpenFHE or Lattigo), if they can be built within the memory cap, to replace the (est.) figures above.

## Structural decomposition of the refresh (why noise is the root cost)
- **Packed bootstrapping:** CoeffToSlot (a linear map, O(log N) rotation levels with BSGS), then EvalMod (a polynomial approximation of x mod q, depth about 8–12), then SlotToCoeff. Each level costs about one ciphertext multiplication or rotation.
  - So **c_refresh ≈ (15–30) · c_mul** per slot, and amortized over L ≈ 15 levels, the refresh costs about **1–2 c_mul per slot per level**.
- **A ciphertext multiplication** with key switching costs about O(ℓ²·log N) word operations per slot, where ℓ = number of RNS limbs. ℓ grows with the noise budget needed (depth): ℓ ≈ 10–30.
- **So both terms trace back to the noise budget.** A packed scheme whose noise doesn't grow would need ℓ = O(1) limbs and no bootstrapping. The cost per slot would drop from about ℓ²·log N ≈ 10³–10⁴ cycles to about log N ≈ 16 operations: **near-native.**

**This gives the quantitative case for packed noise-free (or non-accumulating-noise) FHE: about ℓ² ≈ 10²–10³× in per-slot cost.** It also explains why near-native requires *both* packing *and* noise-freedom, and why door 1 alone (unpacked, RSA-scale) reaches only 10³.

**A sharpened open problem (P-pack).** A ring R_q with S slots, ciphertexts of O(S) words, and + and × costing O(polylog) word operations per slot, such that encryptions of 0 are not recognizable and correctness holds at unbounded depth.
- By Theorem 11, the ciphertext structure needs hidden subgroup structure with hard DL, and Theorem 13 rules out algebraic encodings.
- Lattice structure is public-order (Z_q^N), which explains noise growth (Thm 11).
- **So P-pack needs a lattice-like rate with a hidden-order-like group structure.** That is a new kind of object, and one way to state precisely what "noise-free and near-native" would require.

### Where P-pack runs into the earlier barriers
- **Explicit-vector ciphertexts with coordinatewise operations** form an explicit abelian group, which Theorem 11 breaks (Howell or Smith normal form over Z_M, even with a hidden Q | M).
- **Non-coordinatewise but fast operations** would be hidden-basis nonlinear maps of the form T ∘ (coordinatewise) ∘ T⁻¹. If T is public, they are explicit again. If T is hidden, the published map is a low-degree multivariate gate, and notes 07 and 10 apply: at most n keys, the composition-form obstruction, the dimension-count attack.
- **Algorithmic group laws** (class-group-like) at lattice rate would need hidden-order groups whose elements carry Θ(1) bits of plaintext per bit of encoding *and* whose order factors into many large primes (ECM). Both can't hold.

**So P-pack runs into the same barriers as door 1 and the multivariate gate.** For now, the realistic near-native route is door 2: refresh cost.

## Published data points (via search snippets; thread counts unverified)
- **Eurocrypt 2026 artifact (OpenFHE, N = 2^16, 1535-bit modulus):** bootstrap 15.8 s total, **0.48 ms amortized per slot** (≈ 1.5·10⁶ cycles at 3 GHz). This matches the (est.) row above.
- **ePrint 2026/2119:** single complex-valued CKKS ciphertext bootstrapped in **8.2 ms**, 4.6 ms amortized in batches of 64 (platform not stated). This is a latency-oriented regime, relevant to the single-request metric.
- **TUTTI (ePrint 2026/2848):** 4.6 ms on 32 threads for one message.
- **ePrint 2025/1301:** CKKS functional bootstrapping, 47.5× amortized and 95× latency speedups single-threaded for 16-bit LUTs, relative to the prior method.

**Reading.** Amortized per-slot refresh ≈ 10⁶ cycles. Spread over ≈ 15 levels, that is ≈ 10⁵ cycles per slot-level. Near-native needs ≈ 10 cycles, so the remaining gap is **≈ 10⁴ on refresh alone.**

## Boolean gates via CKKS (the packed-refresh record for bits)
- **Bae–Cheon–Kim–Stehlé, "Bootstrapping Bits with CKKS" (EUROCRYPT 2024, ePrint 2024/767):** ≈ **17.6 µs amortized per binary gate**, single-thread CPU (≈ 5·10⁴ cycles). For comparison, TFHE is ≈ 10 ms per gate: about 500× better in throughput.
- **"Bootstrapping Small Integers With CKKS" (ePrint 2024/1637):** a further 2.4× (≈ 7 µs per gate).
- **GPU (arXiv 2611.31335):** ≈ 0.3 µs per bit amortized.

**Gap for gate-level near-native:** a native bit operation is ≈ 1/64 of a cycle in word-parallel form, so even 7 µs per gate is about 10⁶× slower *per bit operation*. Word-level packed arithmetic (BGV/CKKS slots holding integers) is the better path: ≈ 10³–10⁴ per word-op today (above).

## A structural floor for RLWE with polynomial bootstrapping (heuristic model)
Model:
- the bootstrap consumes D_b levels (CoeffToSlot, EvalMod, SlotToCoeff), with D_b ≈ 10–15;
- after it, L levels are available for computation;
- the modulus has ℓ ≈ D_b + L limbs;
- a multiplication or rotation costs ≈ ℓ²·log N word operations per slot (key switching);
- the bootstrap costs ≈ D_b of those.

Per slot per useful level:

  cost(L) ≈ [ D_b·(D_b + L)² + L·(D_b + L)² ] · log N / L.

The refresh term D_b(D_b + L)²/L is minimized at L = D_b, where it equals 4D_b². The compute term (D_b + L)² is then also 4D_b². So **cost ≥ 4D_b²·log N for every L**, up to constants. Larger L makes the compute term grow, and smaller L makes the refresh term grow.

With D_b ≈ 12 and log N = 16: **≈ 10⁴ word operations per slot per level.** That matches the measured ≈ 10⁵ cycles above (constants, NTT overheads).

**The floor is set by D_b**, the depth of homomorphic decryption:
- **EvalMod** approximates x ↦ x mod q (a sine-type function) to precision 2^{-p} over an input range K. That needs a polynomial of degree ≈ K·p, hence depth ≈ log₂(K·p) ≈ 8–10, plus the linear transforms. So **D_b ≳ 10 is inherent to polynomial-approximation bootstrapping.**
- **Near-native (≈ 10 operations per slot-level) would need D_b = O(1) and ℓ = O(1)**, that is, a refresh of *constant multiplicative depth*. That is impossible by polynomial approximation, and the non-polynomial alternative (TFHE blind rotation per slot) costs Θ(n) external products per slot.

**Conclusion.** Inside the RLWE-plus-polynomial-bootstrapping paradigm, the per-slot floor is ≈ D_b²·log N ≈ 10³–10⁴ operations. Near-native needs one of:
- (a) a constant-depth refresh, a new idea;
- (b) noise that doesn't accumulate at all (P-pack, note above);
- (c) a different hardness paradigm.

Door 2 can buy perhaps 10–100× through engineering (constants, NTT, hardware). The last 10²–10³ needs new mathematics, the same conclusion the noise-free track reached from the other side.

**Research question D2-Q1 (constant-depth refresh):** is there a homomorphic evaluation of "x mod q, rounded" whose multiplicative depth doesn't grow with precision? Lookup-table style evaluation via ring automorphisms (as in blind rotation) has depth 1 per secret coordinate but n coordinates sequentially. Could the coordinates be **batched across slots**, so that one automorphism-based step processes coordinate i for all slots at once? Then the cost per slot is n·(one rotation)/S ≈ n·ℓ²·log N/S. For n ≈ 1000 and S ≈ 3·10⁴, that is **≈ ℓ²·log N/30**, potentially far below D_b²·log N. *This is worth checking against the literature (batched blind rotation; Micciancio–Sorrell amortized FHEW; Guimarães et al.; De Micheli et al.).*

**D2-Q1 literature.**
- **Micciancio–Sorrell (ePrint 2018/532)** and **De Micheli–Kim–Micciancio–Suhl, "Faster Amortized FHEW Bootstrapping using Ring Automorphisms" (ePrint 2023/112, PKC 2024)** batch the blind rotation across many ciphertexts. They get Õ(n^ε) amortized cost per bit, using an NTT whose twiddle-factor multiplications are ring automorphisms, plus a new scheme-switching step.
- **Their noise grows multiplicatively along the batched transform**, which is why the cost is n^ε rather than polylog.
- **Their PKC 2024 slides:** "no clear winning candidate in terms of practical performance" among the amortized approaches.

So batched blind rotation is known. The open part is to make it constant-depth *and* low-noise. Concretely: a batched NTT-style decryption whose noise grows additively rather than multiplicatively (as with GSW-type asymmetric products, where noise of a product ≈ noise of the left factor times a small digit expansion, plus the noise of the right factor). Next step: work out the noise recurrence of the automorphism-based NTT and see whether a GSW-style (asymmetric) ordering makes it additive.

**Liu–Wang, "Batch Bootstrapping I and II" (EUROCRYPT 2023).**
- Part I gives Õ(λ^0.75) amortized FHE multiplications per LWE ciphertext.
- Part II gives **Õ(1) amortized FHE multiplications per bootstrapped ciphertext, within a polynomial modulus.**

So in operation-count terms, D2-Q1 already has a positive answer asymptotically. The open part is concrete: the hidden polylog factors and the cost of each "FHE multiplication" (≈ ℓ²·log N word operations) are what keep it from being practical. **Refined target:** make Liu–Wang-style batch bootstrapping concrete, with constant ℓ, and measure it. Next step: read Part II's algorithm closely enough to estimate its concrete constants.
