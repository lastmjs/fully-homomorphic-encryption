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
