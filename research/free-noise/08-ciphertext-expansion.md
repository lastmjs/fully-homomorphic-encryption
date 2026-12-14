# Ciphertext expansion is the floor for streaming encrypted ops

*Research log, 2026-12-14. Measured with runtime/bgv31.*

Elementwise encrypted ops (add, affine) in bgv31 run at memory bandwidth (≈ 11.6 GB/s measured). Their slowdown vs a JS loop over Int32Array is therefore ≈ the byte ratio:

  expansion = (parts) · logQ / log t = 2 · 93 / 16 ≈ 11.6 (measured add: 9×; reductions read-only: 5–6×).

## Levers, with estimated gains for linear-only data
| Lever | Expansion | Gain | Cost / caveat |
|---|---|---|---|
| Today (2 parts, ℓ = 3, t = 2^16) | 11.6 | — | — |
| ℓ = 2 for depth-0 (linear) data | 7.8 | 1.5× | noise budget ≈ 62 bits: enough for sums of ≲ 2^20 fresh ciphertexts (est.) |
| **Shared mask, k secrets:** (a, b₁…b_k) with bᵢ = −a·sᵢ + t·eᵢ + mᵢ | (k+1)/k · logQ/log t | ≈ 1.6× at k = 4 | security: k RLWE samples with a common a and independent secrets; a standard hybrid argument (as in Regev-style multi-bit encryption with a shared matrix). Linear ops act part-wise. Products across different secrets need care. |
| Larger t per slot (t ≈ 2^30, ℓ = 4) | 2 · 124/30 ≈ 8.3 | 1.4× | bigger Q for the same noise margin |
| Seeded masks (fresh ciphertexts only) | ≈ 5.8 | 2× on inputs | the mask is regenerated from a seed; lost after the first homomorphic op |

**Combining ℓ = 2 + shared mask (k = 4) + t ≈ 2^30:** expansion ≈ 1.25 · 62/30 ≈ 2.6, so streaming linear ops would land at **≈ 2–3× vs Node** (est.).

**Next experiment:** a shared-mask variant in bgv31 (k = 4 secret slots per mask). Measure add, sum and affine, and check decryption.

## Result: shared mask, k = 4 (bgv31 `encrypt_shared`, ℓ = 3, n = 2^20, one core)
- Correct: round trip, add, and sum (all 4 secret blocks) are exact in tests.
- **add: 12.8 → 7.7 ns per element (1.67×; ≈ 5× vs a warmed Node loop). sum: 6.6 → 5.5 ns (1.2×; ≈ 5×).** The add gain matches the expansion ratio (8 → 5 polynomials per 4N slots = 1.6×).
- **Caveats:**
  - Plaintext add/affine must touch every bᵢ.
  - Products need the same secret on both sides (slot block i × slot block i gives a degree-2 term in sᵢ: fine for results going to the key holder).
  - Security: k RLWE samples sharing a, with independent secrets and errors. By the hybrid argument this is as hard as RLWE (standard, e.g. multi-secret LWE in Regev / Peikert–Vaikuntanathan–Waters packing). No new assumption.

## Result: ℓ = 2 (`--features ell2`, logQ ≈ 62) × shared mask (n = 2^22, out of cache; i7-9750H, 12 MB L3)
| Format | add ns/elem | sum ns/elem | add vs Node (1.4 ns) | sum vs Node (1.1 ns) |
|---|---|---|---|---|
| ℓ = 3, ordinary | 13.7 | 6.2 | 9.8× | 5.6× |
| ℓ = 3, shared mask k = 4 | 7.6 | 4.3 | 5.4× | 3.9× |
| ℓ = 2, ordinary | 9.3 | 4.2 | 6.6× | 3.8× |
| **ℓ = 2, shared mask k = 4** | **5.0** | **2.9** | **≈ 3.6×** | **≈ 2.6×** |

- All bgv31 tests pass at ℓ = 2, including the encrypted·encrypted dot and the degree-2 multiply: depth-1 products fit in 62 bits at these sizes.
- At n = 2^20 the ℓ = 2 shared format fits in L3 (10 MB) and reads 1.7 ns for add. That is a cache effect, so the out-of-cache numbers above are the honest ones.
- **Streaming linear encrypted ops at ≈ 2.6–3.6× of a warmed Node loop on one core**, with an exact standard-RLWE scheme.

## Dot products by format (n = 2^22, out of cache)
| Format | dot ns/elem | vs Node dot (1.5 ns) |
|---|---|---|
| ℓ = 3 ordinary (fused Karatsuba) | 6.5 | 4.3× |
| ℓ = 3 shared mask | 6.6 | 4.4× |
| **ℓ = 2 ordinary** | **4.1** | **≈ 2.7×** |
| ℓ = 2 shared mask | 4.8 | 3.2× |

- The shared-mask dot (`dot_shared`) is exact, using 9 products per 4N slots instead of 12. It isn't faster: 9 u64 accumulator planes per limb (≈ 1.2 MB) spill out of L2.
- For dot products, the ordinary format at ℓ = 2 is best.
- **Best measured one-core ratios vs warmed Node loops, exact RLWE:** sum ≈ 2.6×, dot (enc·enc) ≈ 2.7×, add ≈ 3.6×.
