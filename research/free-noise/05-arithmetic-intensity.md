# Arithmetic intensity per level decides the slowdown (packed RLWE)

*Research log, 2026-12-14. Uses measured primitives (note 04); the refresh figure is to be replaced by the OpenFHE measurement.*

## Heuristic floor on refresh cost per slot
Refresh = homomorphic decryption:
- **linear part:** CoeffToSlot and SlotToCoeff, ≈ 2·log N/b rotation levels with BSGS (b = level budget). Each level costs ≈ √(radix) key switches;
- **rounding part:** EvalMod, depth d_r ≈ 8–10, ≈ 2·d_r non-scalar multiplications (Paterson–Stockmeyer).

Each key switch or multiplication costs ≈ C_ks per slot. Measured at ℓ = 4: C_ks ≈ 1.8–3·10³ cycles, larger at the top of the chain where ℓ ≈ 20–25.

**Refresh ≈ (30–60)·C_ks(ℓ_top) ≈ 3·10⁵–10⁶ cycles per slot.** This matches the published 0.48 ms per slot.

## Slowdown as a function of the workload
Let L be the levels available after a refresh, and I the arithmetic intensity: operations per slot per multiplicative level. Cost per operation:

  c ≈ c_arith + refresh/(L·I),

where c_arith ≈ 30–90 cycles for add, scalar ops and lazy tensor products, and a relinearization is amortized when products feed sums.

| Workload | I (ops per slot-level) | Refresh share (cycles) | Total ≈ × native |
|---|---|---|---|
| Branchy scalar code (compiled to circuits) | ≈ 3–10 | ≈ 10⁴–3·10⁴ | **≈ 10⁴** |
| Typical vectorized code | ≈ 30–100 | ≈ 10³ | **≈ 10³** |
| Dense linear algebra (inner dimension 1000) | ≈ 2000 | ≈ 50 | **≈ 10²** (c_arith dominates) |
| Streaming adds, scalar maps (no ct × ct) | ∞ (no levels consumed) | 0 | **≈ 10–30** |

## Consequences
1. **Near-native (≈ 10–30×) is already reachable for linear and additive workloads** with packed RLWE today, by measurement on this CPU. Examples: aggregation, linear models, encrypted scalar transforms, prefix sums.
2. **Dense linear algebra reaches ≈ 10²×**, limited by c_arith (the tensor product). Smaller ℓ, 31-bit limbs and an NTT-friendly layout could bring it to ≈ 30–50×.
3. **General branchy code stays at ≈ 10³–10⁴×.** Here the refresh share dominates because intensity per level is low. **Noise-free multiplication (door 1 or P-pack), or a constant-depth refresh, is exactly what that regime needs.**
4. That gives a precise research target: **lower the refresh cost per slot by about 100×, or raise the intensity through compilation (e.g. batching independent program paths into slots: SIMT-style execution of many inputs or branches).**

## The SIMT observation (compiler lever)
A single user's program is one input, but branches can be evaluated on *both* sides at once ("oblivious execution"), which fills slots with alternative paths. Loops over data structures also fill slots. Converting control flow into data parallelism is what lifts I. This lies outside cryptography and is a compiler problem, consistent with note 14.

## A refresh-free regime that already exists: input-controlled branching
In GSW-style external products (CMux: b ⊡ (c₁ − c₀) + c₀), noise grows **additively** along a chain when the selector b is a fresh GSW encryption, as in TFHE vertical packing and Brakerski–Vaikuntanathan 2014.
- **Programs whose control flow depends only on input bits** (decision trees, LUTs and finite automata over the inputs) run at length L with noise ≈ L·B. The modulus needs only log L extra bits, so a small ℓ suffices and **no refresh is needed.**
- Selectors computed from intermediate data must first be converted to GSW (circuit bootstrapping), and that is where refresh comes back.

**So the refresh is needed exactly at data-dependent control.** The open problem narrows to cheap conversion of a computed bit into a GSW selector: a "circuit bootstrap" that costs about as much as a CMux. Today it costs ≈ a PBS or more (≈ 10–30 ms scalar).
- **State of circuit bootstrapping:** Wang et al. (EUROCRYPT 2024, ePrint 2024/323) report 9.9× faster circuit bootstrapping than TFHE's and AES-128 in 26.2 s single thread. Fregata and Thunderbird (2023–24) bring sequential AES to 86 s and 46 s. Per-bit conversion is still ≈ ms-scale (≈ 10⁶–10⁷ cycles), against ≈ 10³ for a CMux. **Gap ≈ 10³–10⁴.**

## Floor for multiplication-heavy code (heuristic, RLWE with gadget key switching)
- Relinearization must decompose c₂ in coefficient form, so at least one inverse NTT plus forward NTTs into the key's basis. That is **Ω(log N) word operations per slot**, with an AVX2 constant of ≈ 11–27 cycles per coefficient-NTT and ≈ 4–12 NTT-equivalents per slot in practice. **Floor ≈ 50–300 cycles per multiplication per slot.**
- Native: ≈ 1 cycle (C++); ≈ 6 cycles (JS element access plus multiply).
- **So multiplication-heavy code stays ≥ 10–50× vs Node under RLWE**, unless relinearizations are amortized (lazy, dataflow-aware) or avoided entirely.
- Measured: 97 ns ≈ 290 cycles per element (tuned) is at the top of this range.

Improvements that survive this floor:
- (i) **Compiler-driven lazy relinearization:** relinearize only when a degree-2 value feeds another multiplication. Sums of products are free.
- (ii) **Hoisting:** one decomposition shared by many rotations or key switches of the same ciphertext.
- (iii) **AVX-512 IFMA** (≈ 2–4× on NTTs).

Below ≈ 10× for multiply-heavy code needs a multiplication that **doesn't increase ciphertext degree**, i.e. the noise-free / door-1 object (a self-bilinear map), or a native external-product structure.

## Cost-model compiler results (`costmodel/costmodel.py`; measured kernel costs; lazy relinearization; client-aided refresh every 3 levels)
| Program (vectorized over n elements) | FHE ns/elem | Node ns/elem | **vs Node** |
|---|---|---|---|
| Encrypted matrix–vector row, k = 64 (enc W, enc x) | 1225 | 251 | **4.9×** |
| Affine stream, 32 rounds (plaintext coefficients) | 128 | 109 | **1.2×** |
| Horner degree 8, encrypted coefficients | 2383 | 33 | 72× |
| Horner degree 32 | 11347 | 127 | 90× |

- **Shape decides everything.** Sums of products amortize relinearization and are near-native. Sequential multiplication chains pay relin + modswitch (≈ 106 ns) plus a share of refresh at every step, so ≈ 70–90× **even with the cheap client-aided refresh.** With CKKS bootstrapping as the refresh, chains would be ≈ 10³–10⁴×.
- For chains, the lever is a multiplication without relinearization or refresh: door 1, or a GSW chain with input-controlled selectors.

## Program shape matters for chains too: Paterson–Stockmeyer (cost model, plaintext coefficients)
| Degree | Horner vs Node | Paterson–Stockmeyer vs Node |
|---|---|---|
| 8 | 84× | 47× |
| 32 | 104× | 53× |
| 128 | 109× | **30×** |

- PS cuts the number of ct×ct multiplications from d to ≈ 2√d. The rest are plaintext-scalar mul-adds, which are cheap and need no relinearization.
- The overhead **falls with degree**, with degree. Modeled with tree-combined giant steps: **48× (d = 32), 33× (128), 18× (512), 8.6× (2048).** The tree form is no better than linear PS at d = 128, but it keeps depth logarithmic, so it is the one to use at large d. The cost is dominated by the d plaintext mul-adds plus O(√d) relin+refresh.
- So "polynomial approximation of non-polynomial functions" (activations, exp, division by Newton iteration) is **not** stuck at the ≈ 100× chain rate. A compiler that rewrites sequential chains into PS / tree form recovers ≈ 2–4×.
- **This is the second compiler pass the runtime needs**, after lazy relinearization.

## Refresh sensitivity (cost model, L = 3 levels per refresh)
| Refresh cost per slot | matvec k=64 | PS-tree d=128 | PS-tree d=2048 | Horner d=32 (enc coeffs) |
|---|---|---|---|---|
| 0.75 µs (client-aided) | 5× | 33× | 9× | 90× |
| 29 µs (100× cheaper than measured) | 5× | 1,017× | 238× | 2,347× |
| **2.9 ms (measured CKKS boot, 4096 slots)** | 5× | **≈ 10⁵×** | **≈ 2·10⁴×** | **≈ 2·10⁵×** |

**The quantitative door-2 target.** For multiplicative code within ≈ 10× of Node without an online client, refresh must cost **≲ 1 µs per slot per refresh**, which is **≈ 3,000× below the measured bootstrap.** Full packing (8× more slots, memory-limited here) and better parameters give maybe 10–30×. The remaining ≈ 100× has to come from a new idea. Linear code (matvec) doesn't care about refresh.

### Calibration against the literature (search 2026-12-14; figures from abstracts/snippets, not re-measured)
- **GPU:** a reported CKKS bootstrap (continuous-CKKS functional bootstrapping of the identity) takes **4.82 ms for 16,384 slots** on an RTX PRO 6000. That is **≈ 0.29 µs per slot, already below the ≲ 1 µs target.**
- **CPU:** a reported single-ciphertext CKKS bootstrap takes 8.2 ms (4.6 ms amortized in batches of 64; small/complex-slot setting, platform unstated; ePrint 2026/2119). Mixed-radix rings report ≈ 3× amortized speedups.
- **Implication for the goal.** On an AWS **GPU** instance (g6/g6e/p5 class), multiplicative code under the cost model gets refresh at ≈ 0.3 µs per slot, which puts PS-tree polynomials and chains at **≈ 10–50× vs Node with no online client.** That is roughly the client-aided row of the table above. On a commodity **CPU**, the gap to target is ≈ 30–3,000×, depending on how far full packing and these optimizations go.
- **Revised door-2 statement:** the target is already met on GPU hardware. Door 2 remains open for CPU-only deployments, and for data-dependent branches (selector conversion), which this cost model does not cover.

## Branches: comparison cost (cost model; composite minimax sign, 4 stages of degree 15, plus select)
| Refresh | compare+select per element | vs a native branch | vs a 20-op Node loop body |
|---|---|---|---|
| client-aided 0.75 µs | ≈ 22 µs | ≈ 2·10⁴× | ≈ 640× |
| GPU-class 0.29 µs (kernels still CPU-costed) | ≈ 11 µs | ≈ 10⁴× | ≈ 300× |
| CPU boot measured | ≈ 70 ms | ≈ 7·10⁷× | ≈ 2·10⁶× |

- **Cheap refresh alone doesn't fix branches.** A comparison in arithmetic FHE costs ≈ 60 ct×ct multiplications (≈ 10 µs even with free refresh).
- The fix is an **encoding where a comparison is one refresh**: functional bootstrapping / LUT evaluation on small digits (TFHE-style, or CKKS functional bootstrapping as in the 2026 GPU paper). At ≈ 0.3 µs per slot per functional boot, compare+select costs ≈ 1–2 refreshes, **≈ 300–600× vs a native branch** and ≈ 10–20× vs a loop body.
- **New door-2 subtarget:** functional bootstrapping of a small LUT at refresh cost, on CPU.
- Branch-heavy code also loses to **predication**: both sides of every branch get evaluated, which multiplies cost by the branch fan-out. A compiler should prefer arithmetic selects and branch-free rewrites (like the PS rewrite for chains).

## CPU floor for CKKS-style refresh per slot (operation count)
- One FBT at N = 2^15 does ≈ 60 key switches (CtS + Chebyshev + StC) over ≈ 16 limbs, with dnum ≈ 3.
- Each key switch is ≈ 2·(ℓ + α)·dnum ≈ 120 NTTs of size N. Per slot (N/2 = 16384 slots, ≈ 2N log N ≈ 30 word-ops per coefficient per NTT): **≈ 60 · 120 · 30 · 2 ≈ 4·10⁵ word-ops ≈ 45 µs at ≈ 10 G ops/s (AVX2 vectorized).**
- **Measured: 195 µs.** That leaves ≈ 4× engineering headroom (hoisting, AVX-512 IFMA, fused key switch), so ≈ **50 µs per slot on one core is the realistic CPU target for this algorithm family.**
- **The 1 µs goal is ≈ 50× below that.** It needs ≈ 50× fewer key switches × limbs per slot. Candidates:
  - (a) Refresh with a tiny modulus: LWE-style batch refresh with ℓ = 1–2 limbs (note 02). Liu–Wang–style amortization is asymptotically Õ(1) per slot but has huge constants.
  - (b) Cut the CtS/StC rotation count by keeping data in coefficient form between refreshes (slot-less programs).
  - (c) Multi-core: ≈ 16 cores in parallel gives ≈ 3 µs per slot of wall-clock throughput. **On a 64-core AWS box, ≈ 1 µs per slot of throughput is within reach of engineering alone**, with no new idea (memory permitting).
- **Caveat on (c):** that counts FHE on 64 cores against Node on 1 core. Per-core efficiency stays ≈ 50× off the target. (c) helps a single-threaded Node app's *latency*, not the per-core ratio the goal is about.

### Amortized-LWE refresh vs CKKS FBT (literature + measured)
| Method | Per bit / LUT |
|---|---|
| TFHE PBS (TFHE-rs, measured, 1 thread) | 28.7 ms |
| Liu–Wang amortized functional bootstrapping (ePrint 2023/910, reported) | < 5 ms per binary gate; ≈ 6.7 ms per 9-bit LUT |
| **CKKS FBT (OpenFHE, measured, 1 thread, fully packed)** | **0.195 ms per Boolean LUT** |

- Within today's implementations, slot-packed CKKS functional bootstrapping is the best CPU refresh **by ≈ 25×**. Direction (a) of the floor analysis (small-modulus LWE batch refresh) would have to beat it by ≈ 200×, so its asymptotic Õ(1) advantage would need constants far below today's.
- **Remaining CPU levers, in order:** engineering of the CKKS FBT (≈ 4×); multi-core latency (not per-core); and a new algorithmic idea (≈ 50×, open).
