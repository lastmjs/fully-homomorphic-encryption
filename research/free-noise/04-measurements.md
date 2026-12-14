# Measurements on this CPU (2026-12-14)

The machine has 12 threads and **no AVX-512** (the AVX2 paths ran). Every job ran under the memory-capped runner.

## TFHE-rs v1.9 baseline (`baseline/`, default shortint parameters, 2+2 bits)
| Quantity | Value |
|---|---|
| Keyswitch (single thread) | 3.22 ms |
| Blind rotation / PBS (single thread) | 25.5 ms |
| KS + PBS amortized, 12 threads | 6.53 ms |
| FheUint64 add (12 threads) | **749 ms** |
| FheUint64 mul (12 threads) | **11.9 s** |

At ≈ 0.3 ns for a native 64-bit add, **today's scalar FHE word add is ≈ 2·10⁹× native** on this machine (≈ 2.5·10¹⁰× for mul). This is the honest starting point of the ladder.

## RNS ring primitives at N = 2^16, 50-bit primes (`bench-h1/`, tfhe-ntt, single thread)
| Primitive (per limb) | Time | Cycles per coefficient @ 3 GHz |
|---|---|---|
| Forward NTT | 637 µs | 29.2 |
| Inverse NTT | 618 µs | 28 |
| Pointwise mul-acc | 120 µs | 5.5 |
| Add | 39 µs | 1.8 |

Composed per-slot costs (32768 slots), in cycles per slot:

| ℓ | ct add | pt-scalar mul | ct mul + relin (hybrid KS, dnum = 3) |
|---|---|---|---|
| 2 | 14 | 44 | 1254 |
| 4 | 28 | 87 | 2990 |
| 8 | 57 | 175 | 5626 |
| 16 | 113 | 350 | 11252 |

**Correction to note 03:** a ct-ct multiplication is ≈ 3·10³ cycles per slot at ℓ = 4, not ≈ 256. The NTTs inside key switching dominate (≈ 29 cycles per coefficient-limb, against my implicit ≈ 2). Lazy relinearization (tensor only, ≈ 4ℓ·5.5 ≈ 90 cycles per slot at ℓ = 4) therefore matters a lot.

## Toy BGV noise (`bgv-toy/`, N = 2^12, t = 65537, two 36-bit limbs, no modulus switching)
- Fresh budget 51.7 bits. After one multiplication + relinearization: correct, budget 10.4 bits (41.3 consumed).
- **With modulus switching** (three 36-bit limbs): fresh budget 87.8 bits. After one switch (ℓ = 2): 49.2 bits, i.e. a noise floor of ≈ 22 bits. After a multiplication, relinearization and a switch (ℓ = 1): 10.3 bits left (noise ≈ 25 bits), and the result decrypts correctly.
- **Measured: a level costs ≈ 26 bits of modulus at t = 2^16, N = 2^12.** That confirms the ≈ 28 bits/level heuristic (≈ 30 at N = 2^16). One 36-bit limb gives one level; 50-bit limbs give about 1.7.

## Where the ladder stands, measured
- Scalar TFHE word ops: ≈ 10⁹–10¹⁰×.
- Packed BGV, per slot: add ≈ 10–30×, plaintext mul ≈ 40–90×, ct mul ≈ 10³×, before refresh.
- **For packed word arithmetic, add and scalar ops are already near the 10–100× rung.** The gap to near-native is carried by (i) ct-ct multiplications (≈ 10³) and (ii) refresh.

## 31-bit vs 50-bit RNS primes on AVX2
| Prime | NTT, cycles per coefficient | Mul-acc, cycles per coefficient |
|---|---|---|
| 31-bit | 10.9 | 1.89 |
| 50-bit | 27.3 | 6.0 |

**Per bit of modulus**, 31-bit primes are 0.65× the NTT cost and 0.5× the mul-acc cost. Since one level costs ≈ 26–30 bits, a **31-bit limb is about one level**, which makes it the natural unit. Projected ct-mul+relin at an equivalent modulus: ≈ 0.6× the 50-bit figures, i.e. **≈ 1.8·10³ cycles per slot for 4 levels of headroom.**

## Published: functional bootstrapping (comparisons and LUTs) via CKKS
| Work | Function | Amortized cost |
|---|---|---|
| Alexandru–Kim–Polyakov (ePrint 2024/1623) | 8-bit LUT | **0.75 ms per value** (≈ 2·10⁶ cycles) |
| SI-BTS (ePrint 2024/1637) | 8-bit LUT on 2^12 ciphertexts | 3.75 ms (single thread, 128-bit) |
| Dumezy–Alexandru–Polyakov et al. (2025/1301) | 16-bit LUT | 47.5× amortized speedup over AKP |

**So a non-polynomial operation (comparison, branch) costs ≈ 10⁶× native, amortized.** This is the bottleneck for branchy code (the door-2 regime in note 05).

**Polynomial-sign alternative (estimate).** A comparison on packed CKKS/BGV data via a composite minimax sign polynomial (Lee et al.) uses, for 8–16-bit inputs, depth ≈ 10–14 and ≈ 15–25 non-scalar multiplications. At ≈ 2–3·10³ cycles per slot each, that is **≈ 5·10⁴ cycles per slot plus the refresh share: ≈ 10⁴–10⁵× native.** It beats the 0.75 ms LUT figure when only comparisons, not arbitrary LUTs, are needed.

## CKKS bootstrapping on this machine (OpenFHE 1.6.1, `ofhe-bench/`)
**Parameters:** HEStd_128_classic, SPARSE_ENCAPSULATED secret, N = 2^16, depth 18, logQ = 1123, level budget {3,3}, dnum = 2, **4096 slots (sparse packing)**.

| Threads | Bootstrap | Per slot | ct mult+relin+rescale | ct add | Peak RSS |
|---|---|---|---|---|---|
| 1 | **12.0 s** | 2.94 ms | 79 ms (19 µs per slot) | 0.59 ms | 5.9 GB |
| 12 | 5.4 s | 1.32 ms | 40 ms | 0.48 ms | 6.2 GB |

- Output precision 21–22 bits; 3 levels available after bootstrap (one is consumed by the measured multiplication).
- **Full packing (32768 slots) did not fit the 6 GB memory cap** (the rotation keys are too large), so it was not measured. Published: 15.8 s full-slot ≈ 0.48 ms per slot (note 01), consistent with ≈ 8× better amortization than this sparse run.
- Multithreading gives only 2.2× on 12 threads (memory-bound).

**Consequences.**
1. **Refresh per slot ≈ 0.5–3 ms ≈ 1.5–9·10⁶ cycles.** With 3–10 levels per refresh and intensity I, the refresh share per op is ≈ 10⁶/(L·I) cycles. Near-native for general code would need L·I ≈ 10⁵, so **refresh is the dominant gap: ≈ 10³–10⁴× too expensive for branchy code.** This confirms note 05 with real numbers.
2. **Memory is a hard constraint on commodity machines.** A full-slot bootstrap at 128-bit security needs more than 6 GB of keys and working set. That sets the CKKS bootstrapping floor on a 32 GB box at one job at a time.

### Phase breakdown (OpenFHE built with BOOTSTRAPTIMING, 1 thread, same parameters, 3 runs)
| Phase | Time | Share |
|---|---|---|
| CoeffToSlot (encoding, linear) | 4.86–5.00 s | 40% |
| EvalMod (approximate mod reduction, polynomial) | 4.52–4.59 s | 37% |
| SlotToCoeff (decoding, linear) | 1.97–2.04 s | 16% |
| ModRaise and other | ≈ 0.6 s | 5% |
| **Total** | **12.2 s** | |

**Reading.** The linear transforms (56%) and the polynomial evaluation (37%) are comparable. A 1000× cheaper refresh can't come from optimizing one phase; it needs **a different refresh altogether**, which confirms the theoretical floor in note 01. Linear transforms scale with the slot count (√slots rotations with BSGS), while EvalMod is per-ciphertext. At full packing (32768 slots), EvalMod's per-slot share drops 8× and the linear transforms dominate.

### SlotsToCoeffs-first variant (OpenFHE `EvalBootstrapSetup(..., true, true)`), same N, 1 thread
- Bootstrap 12.2 s total (StC ≈ 1.8 s at the low level, then CtS 4.9 s and EvalMod 4.6 s). Output: **6 levels available** at 34-bit precision, against 3 levels at 22 bits in the standard variant.
- **Refresh cost per useful level: ≈ 2.0 s against ≈ 4.1 s**, a 2× gain in amortization. Engineering levers of this kind are worth ≈ 2–10× in total, not 10³.

## End-to-end workload slowdowns vs native (OpenFHE BFV, t = 65537, 128-bit, N = 8192, n = 2^20 values; `ofhe-bench/workloads.cpp`)
| Workload | FHE (1 thread) | Native (vectorized C++) | **Slowdown** | 12 threads |
|---|---|---|---|---|
| W1 sum of vector | 29.8 ms | 0.28 ms | **105×** | 99× |
| W2 affine 3x + 7 | 103 ms | 0.63 ms | **164×** | 66× |
| W3 dot with plaintext weights | 47.9 ms | 0.75 ms | **64×** | 70× |
| W4 encrypted × encrypted (elementwise) | 1389 ms | 1.18 ms | **1178×** | 1421× |

**Honest reading.**
- Linear and aggregate workloads are **≈ 10²× today** with an off-the-shelf library. That is the 3rd rung, not yet near-native.
- The raw-primitive bound (bench-h1: ≈ 2 cycles per coefficient-limb for add) predicts ≈ 10–30×, so ≈ 5–10× is library overhead (allocation, generality), which can be engineered away.
- **Encrypted × encrypted is ≈ 10³×** even without refresh. BFV multiplication (scale-invariant tensoring with base extension) is costlier than BGV/CKKS; the bench-h1 BGV estimate is ≈ 3·10³ cycles per slot ≈ 10³×.
- **Native baselines are auto-vectorized loops (≈ 0.3 ns per element).** Against scalar JS (Node) the ratios would be ≈ 3–10× smaller. For the "Node app" goal, linear workloads are ≈ 10–30× slower than plain JS today.
- Multithreading barely helps at this size (memory-bound, and OpenFHE parallelizes within operations).


### Against plain Node.js v24 (JS arrays, n = 2^20, same machine)
| Workload | Node.js | FHE (OpenFHE BFV, 1 thread) | **Slowdown vs Node** |
|---|---|---|---|
| sum | 3.71 ms | 29.8 ms | **8×** |
| affine | 1.76 ms | 103.2 ms | **59×** |
| dot | 8.91 ms | 47.9 ms | **5×** |
| mul | 2.31 ms | 1388.8 ms | **603×** |

**Measured, for the "Node app" goal:**
- sum ≈ 8×, dot product with plaintext weights ≈ 5× (already near-native);
- affine map ≈ 59×;
- encrypted × encrypted ≈ 600×.

Linear and aggregate JS workloads on encrypted data are **within 10× of plain Node today**, before any refresh is needed. The affine number is library overhead: plaintext-scalar multiplication through a full plaintext encoding.
- Checked with `Float64Array` instead of JS arrays: sum 6.4 ms, affine 1.40 ms, dot 9.3 ms, mul 1.80 ms. **The ratios stand** (sum ≈ 5×, dot ≈ 5×, affine ≈ 74×, ct × ct ≈ 770×). JS reductions run at ≈ 3.5–9 ns per element (a serial dependency chain, no SIMD), which is why aggregation is already near-native relative to Node.

### BGV variant (`workloads_bgv.cpp`, OpenFHE chose N = 16384, logQ = 123)
| Workload | FHE (1 thread) | vs C++ | vs Node |
|---|---|---|---|
| sum | 96 ms | 324× | 26× |
| affine | 262 ms | 417× | 149× |
| dot (plaintext weights) | 267 ms | 386× | 30× |
| ct × ct | **757 ms** | 748× | **328×** |

- BGV multiplication is 1.8× faster than BFV here: **0.72 µs ≈ 2.2·10³ cycles per slot**, matching the bench-h1 primitive model (≈ 3·10³).
- Linear operations are slower because OpenFHE picked a larger N for BGV's modulus-switching chain.
- **Best of both today:** linear ≈ 5–8× vs Node (BFV), ct × ct ≈ 330× vs Node (BGV).

### Lazy vs eager relinearization (encrypted · encrypted dot product, n = 2^20, 1 thread)
| Scheme | Eager relin | Lazy relin (one at end) | Gain | Lazy vs Node dot (8.9 ms) |
|---|---|---|---|---|
| BFV | 1445 ms | 1112 ms | 1.3× | 125× |
| BGV | 831 ms | **368 ms** | **2.3×** | **41×** |

- BGV tensor-only costs ≈ 0.35 µs ≈ 10³ cycles per slot, against a primitive model of ≈ 10² (4ℓ pointwise mul-accs). The remaining ≈ 10× is library overhead (memory traffic, per-op allocation, scale management), which a purpose-built runtime would target.
- BFV's tensor needs base extension (scale-invariant), so lazy relinearization helps it little.
- **Encrypted · encrypted dot products: ≈ 40× vs Node today; ≈ 4–10× is plausible with a tuned BGV runtime** (primitive bound).

### Tuned kernel: lazy BGV tensor-accumulate in Rust (`lazy-dot/`, tfhe-ntt 31-bit, N = 2^14, ℓ = 3, 1 thread)
- Encrypted · encrypted dot product of 2^20 elements, streaming part: **17.8 ms = 17 ns ≈ 51 cycles per element.**
- It excludes the final relinearization and the slot-sum (≈ 15 key switches at N = 2^14, ℓ = 3). From bench-h1 primitives (≈ 29 NTTs of 60 µs each per key switch), that is ≈ **26 ms (est.)**.
- **Total ≈ 44 ms ≈ 42 ns per element.**

| Comparison | Ratio |
|---|---|
| vs Node.js dot (8.9 ms) | streaming **≈ 2×**, total **≈ 5×** |
| vs vectorized C++ dot (0.75 ms) | streaming ≈ 24×, total ≈ 59× |
| vs OpenFHE BGV lazy (368 ms) | **≈ 8× faster** (library overhead removed) |

**Milestone (honest):** an encrypted × encrypted dot product, the core of linear algebra and ML on encrypted data, runs **within ≈ 5× of plain Node.js on one core** for n = 2^20, with no refresh needed (depth 1).
- The fixed costs (relinearization and slot-sum) amortize away for larger n.
- Caveats: ciphertexts are stored in NTT form (≈ 48 B per element per operand, against 8 B in plaintext), client encryption and decryption are excluded, and security is per standard RLWE at N = 2^14, logQ ≈ 93 (well within the 128-bit bound of 438 bits).
- **Measured fixed cost** (OpenFHE BGV, N = 2^14, logQ = 123): final relinearization + EvalSum = **87.8 ms**, ≈ 3.4× my tuned estimate of 26 ms. With OpenFHE's fixed cost, the total is ≈ 106 ms, **≈ 12× Node**. With a tuned key switch (est.), ≈ 5×. Either way the fixed cost amortizes for n ≫ 2^20, and the streaming rate (≈ 2× Node) is the asymptote.

### Tuned elementwise ct × ct with relinearization (`lazy-dot/`, N = 2^14, ℓ = 3, 31-bit, digit-per-limb key switching)
- Relinearization: **1.33 ms per ciphertext** (12 NTTs plus 18 mul-accs, and one copy). Tensor: 0.26 ms.
- **Encrypted × encrypted + relin = 97 ns ≈ 290 cycles per element.** The BGV modulus switch after the product (≈ 2ℓ NTTs, ≈ 0.4 ms) is not included; with it, ≈ 120 ns per element (est.).
- Against OpenFHE BGV W4 (714 ns per element): **≈ 6–7× faster.** Against Node elementwise multiply (2.3 ns per element): **≈ 42–52×.**
- **Key switching is 83% of the cost.** Avoiding it (lazy relinearization where the dataflow allows) or making it cheaper (AVX-512 IFMA, fewer NTTs via hoisting) is the lever for the second rung.

### GSW external product at a single 31-bit limb (`lazy-dot/`, N = 2^14, 4 digits of 8 bits)
- **0.78 ms per ciphertext ≈ 47.5 ns ≈ 142 cycles per coefficient.**
- **Caveat:** noise grows additively (no modulus consumption, no refresh) only when the GSW plaintext has **small norm**: a bit, a constant, or a monomial (CMux, blind rotation, branching programs). Slot-packed GSW plaintexts have large coefficients and multiply the noise by ≈ N·t.
- So the refresh-free regime (note 05: input-controlled branching) costs ≈ 50 ns per coefficient per CMux step. Bits processed per step depend on packing: e.g. a CMux over N/2 packed LUT entries (vertical packing) handles one table lookup per ciphertext op.

### Correctness check of the fast kernels (`bgv-toy/`, now using tfhe-ntt pointwise ops)
- With the vectorized mul-acc and in-place digit relinearization, the toy BGV still **decrypts correctly** after mul + relin, and after mul + relin + modulus switch (N = 4096, t = 65537, three 36-bit limbs).
- Cost: tensor ≈ 130 and relinearization ≈ 450 cycles per coefficient (64-bit NTT plan, 36-bit primes). That is consistent with the 31-bit timing kernel (≈ 290 cycles total) once prime size is accounted for (64-bit plan ≈ 2.5× per NTT, note 04).
- **The tuned-kernel numbers rest on a correct implementation, not only timing loops.**

### Negative result: smaller scaling primes (40-bit) to reach N = 2^15
- logQ dropped to 762, but OpenFHE still needed N = 2^16 (the key-switching special primes count toward the 128-bit bound).
- **Output precision collapsed to 3 bits:** EvalMod needs a large scale.
- Bootstrap 10.8 s (−12%). The 16384-slot run exceeded the 6 GB cap.
- **Not viable.** Precision requirements pin the modulus, and the modulus pins N. That is another sign that refresh cost is structural.
- 8192 and 16384 slots (level budget {4,4}, dnum = 2) both exceeded the 6 GB cap. **On this machine's job budget, 4096 slots is the largest measurable CKKS bootstrap at 128-bit security.** Memory, not just time, is a binding constraint for refresh on commodity boxes: rotation keys scale with slots × levels.

### CKKS functional bootstrapping (LUT at refresh cost), OpenFHE v1.6.1 EvalFBT, 1 thread, `ofhe-bench/fbt_bench`
| Setting | Slots | Time | Per slot | RSS |
|---|---|---|---|---|
| Boolean LUT, toy params (N = 4096, no security) | 1024 | 0.43 s | 416 µs | — |
| Boolean LUT, **128-bit**, N = 2^15 | 4096 | 4.2 s | 1017 µs | 2.5 GB |
| Boolean LUT, **128-bit**, N = 2^15 | 16384 | 6.4 s | 389 µs | 3.4 GB |
| Boolean LUT, **128-bit**, N = 2^15, fully packed | 32768 | 6.5 s | **198 µs** | 3.4 GB |
| Boolean LUT, 128-bit, N = 2^16 | 4096 | 8.9 s | 2172 µs | 5.0 GB |
| 8→4-bit LUT, toy params | 8 | 1.5 s | — | — |

- All outputs were exact (max error 0).
- **CPU, one core: ≈ 200 µs per slot per Boolean LUT, fully packed.** That is ≈ 700× above the ≈ 0.29 µs-per-slot GPU figure and ≈ 200× above the 1 µs target.
- Full packing on N = 2^15 fits within the memory cap, unlike plain CKKS bootstrapping at N = 2^16.
- Thread scaling, fully packed Boolean FBT at N = 2^15: 1 thread 6.5 s, 4 threads 3.4 s, 12 threads 3.1 s. **That is only 2.1× from intra-ciphertext parallelism.**
- Multi-core throughput should come from independent ciphertexts in parallel. At ≈ 3.4 GB each, that is memory-bound: a 64 GB AWS box holds ≈ 15 at once.
- **Best case per core ≈ 200 µs per slot**, so ≈ 13 µs per slot on a 16-core box if parallelism is ideal. That is still ≈ 13× above the 1 µs target.
- 8→4-bit LUT at 128-bit security: OpenFHE requires N = 2^16 (depth 24). **It was killed by the 6 GB cap even at 4096 slots.** Not measurable on this machine's job budget.
- At toy parameters it was ≈ 3.5× the Boolean LUT's time per ciphertext (1.48 s vs 0.43 s at N = 4096). So multi-bit LUTs probably cost ≈ 3–5× a Boolean LUT per slot while doing ≈ 8× the bits: **a net ≈ 2× gain per bit, not 8×.**
- Precision drives depth, and depth drives N and memory. That is the same structural wall seen for plain bootstrapping.

### Where FBT time goes (gdb stack sampling, 67 samples inside EvalFBT, fully packed Boolean LUT, N = 2^15)
| Phase | Share |
|---|---|
| Chebyshev series (mod-reduction / LUT polynomial) | ≈ 40%, of which a third is rescaling (ModReduce) and a third key switching |
| CoeffsToSlots (rotations, mult, key-switch precompute) | ≈ 35% |
| SlotsToCoeffs (decoding) | ≈ 9% |
| Other (mod raise, level adjust) | rest |

- It is the same three-way profile as plain bootstrapping (CtS 40 / EvalMod 37 / StC 16).
- **A Boolean LUT pays the full EvalMod machinery.** The polynomial phase is sized for precision the output doesn't need.
- Key generation (EvalBootstrapKeyGen) is 56% of total process time. It is one-time, but at ≈ 10 s it matters for a server's cold start.
- Level-budget sweep (Boolean FBT, N = 2^15, fully packed): {2,2} → 8.5 s, {3,3} → 6.4 s, {4,4} → 6.5 s, {1,1} → killed (rotation-key memory). **OpenFHE's default is already optimal here.**

## CORRECTION (2026-12-14): the Node baselines above were too slow
- A re-measurement with proper warm-up (20 warm-up calls, 200 timed reps, n = 2^20, Node v24): **for-loops run at 1.05–1.8 ns per element** for sum, dot and mul, on Int32Array, Float64Array and plain Array alike. Only `Array.reduce` (9.4 ns) and `Array.map` (17 ns) are slow.
- The earlier baselines (sum 3.7 ms, dot 8.9 ms) were under-warmed by ≈ 3–6×. **Corrected ratios vs an idiomatic, warmed for-loop:**

| Workload (n = 2^20, 1 core) | FHE | Node for-loop | **vs Node (corrected)** | Earlier claim |
|---|---|---|---|---|
| sum (OpenFHE BFV) | 29.8 ms | 1.1 ms | **≈ 27×** | 8× |
| dot, plaintext weights (BFV) | 47.9 ms | 1.5 ms | **≈ 32×** | 5× |
| enc·enc dot, tuned kernel, streaming only | 17.8 ms | 1.5 ms | **≈ 12×** | 2× |
| enc·enc dot, tuned + OpenFHE fixed cost | ≈ 106 ms | 1.5 ms | **≈ 70×** | 12× |
| enc·enc dot, tuned + estimated tuned fixed cost | ≈ 44 ms | 1.5 ms | **≈ 30×** (est.) | 5× |
| ct×ct elementwise + relin, tuned kernel | ≈ 102 ms | 1.6 ms | **≈ 60×** | 42× |

- Against `reduce`/`map`-style JS the old ratios roughly hold (≈ 3–10×). **The "≤ 10× vs Node reached for linear workloads" milestone is withdrawn.** It holds only against slow JS idioms.
- Corrected position: linear workloads ≈ 12–30× vs warmed Node loops with tuned kernels, and the per-element streaming rate (≈ 12×) is the asymptote.

## Node addon prototype (`runtime/node-addon/`, OpenFHE BGV via N-API, correct results verified in JS)
| n = 2^20 | Encrypted | Plain JS loop | Ratio |
|---|---|---|---|
| sum | 94 ms | 1.1 ms | 85× |
| dot (enc·enc, lazy relin) | 422 ms | 1.6 ms | 268× |
| add (elementwise) | 39 ms | 1.5 ms | 25× |
| mul (elementwise) | 782 ms | 1.5 ms | 520× |

- This is library speed (OpenFHE). The tuned kernels are 3–8× faster per operation; wiring them into the addon is the next engineering step.

## Fused kernels (`lazy-dot/`, N = 2^14, ℓ = 3, 31-bit, n = 2^20, 1 core, `-C target-cpu=native`)
| Kernel | ns/elem | Warmed Node for-loop | **vs Node** |
|---|---|---|---|
| enc·enc dot, schoolbook tensor (tfhe-ntt mul_accumulate) | 14.7–16.8 | 1.5 | 10–11× |
| enc·enc dot, Karatsuba on the fly | 13.0–13.5 | 1.5 | ≈ 9× |
| **enc·enc dot, fused Karatsuba + Montgomery + lazy u64 accumulators** | **5.3–6.0** | 1.5 | **≈ 3.5–4×** |
| elementwise add (new ciphertext vector) | 10.6 | 1.5 | ≈ 7× |
| sum (lazy u64 accumulators) | 6.1 | 1.1 | ≈ 5.5× |

- **The fused dot kernel is exact:** 0 mismatches in 147,456 accumulator coefficients against the tfhe-ntt reference (Montgomery factor R⁻¹ removed at the end). It does one pass per coefficient: it reads a₀, a₁, b₀, b₁ once, computes three products, and reduces accumulators only at the end.
- **Single-user shortcut (exact, no security change):** when a result goes back to the key holder, the server can skip relinearization and slot-summing. The client decrypts the degree-2 ciphertext using s² and sums the slots itself. Server cost is then just the streaming rate.
- **In that model, an encrypted·encrypted dot product, sum or add over 2^20 elements runs within ≈ 4–7× of a warmed Node for-loop on one core: the first honest ≤ 10× result.**
- If the result must feed further server computation, add relin + slot-sum: ≈ 15 key switches, ≈ 20 ms with tuned kernels (est. from 1.33 ms per key switch). That gives ≈ 17× at 2^20 and ≈ 4–5× at 2^24 as it amortizes.
- **Still missing:** these are kernels on correctly-shaped but random ciphertext data. The end-to-end secure scheme (CSPRNG, encoding, encryption) exists only in OpenFHE and the 64-bit toy. The next engineering step is a real 31-bit BGV backend for the Node addon.
