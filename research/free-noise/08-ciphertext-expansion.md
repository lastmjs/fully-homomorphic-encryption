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
