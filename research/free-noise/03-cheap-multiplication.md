# Making ciphertext × ciphertext cheap: the bottleneck after refresh

*Research log, 2026-12-14.*

The H1 model (note 02) puts a ct-ct multiplication at ≈ ℓ²·log N word operations per slot, with key switching ≈ 70–80% of it. Ways to cut it:

1. **Skip relinearization (lazy).** Keep degree-2 (or degree-d) ciphertexts and relinearize only before rotations or refresh. The tensor product is 4ℓ pointwise operations per slot, about 4ℓ cycles. Additions of degree-2 ciphertexts cost 3ℓ. For a dot-product-shaped workload (Σ xᵢyᵢ), one relinearization serves many products: **amortized ≈ 4ℓ + KS/k**.
2. **Small ℓ.** With refresh every ≈ 2–3 multiplicative levels (cheap batched refresh, note 02), the modulus needs only ≈ 3–4 limbs. Then the tensor costs ≈ 16 cycles per slot.
3. **Plaintext modulus engineering.** Word arithmetic mod 2^32 or 2^64 isn't native to BGV slots (t prime). Options: CRT over several slot primes (each word spread over k slots, k ≈ 3 for 64-bit), or BGV with t = 2^r and sparse slot structure (fewer slots). That costs a factor k ≈ 3–4.

## Revised H1 estimate (lazy relinearization, ℓ = 4, refresh every 2 levels)
Per slot, for a mix with multiplication fraction f:
- add: 2ℓ = 8
- mul (tensor, lazy): 4ℓ = 16
- relin (shared over ≈ 4 products): ≈ KS(ℓ=4)/4 ≈ 60/4 ≈ 15
- refresh every ≈ 2 multiplicative levels: ≈ 10⁴ / (2·k_level), with k_level = operations per slot per level. For k_level ≈ 10, that is **≈ 500 per op.**

**So refresh still dominates unless operations per level are large.**

Near-native therefore reduces to **refresh cost per multiplicative level ≲ 10·k_level cycles**: ≈ 100 cycles per slot-level for typical code. Today the batched model gives ≈ 5·10³ per slot-level. **Remaining gap ≈ 50×.**

That is a big reduction from the ≈ 10⁴ gap at the start of the day, because of three amortization levers taken together: batching, lazy relinearization, and a small ℓ.

## Where the remaining 50× could come from
1. **The inner-product step** (n·ℓ·2 ≈ 5·10³ per slot) dominates the batched refresh. Replace LWE-dimension-n inputs with **RLWE-native refresh**, that is, ordinary CKKS/BGV bootstrapping with SlotToCoeff and CoeffToSlot. That brings the per-slot cost of the linear part to O(log N · ℓ²·BSGS/S·N) ≈ hundreds of cycles.
2. **Small-q EvalMod:** depth ≈ 5 with ℓ ≈ 4 gives ≈ 5·16·4 ≈ 300.
3. **So a well-engineered, small-ℓ, thin-plaintext BGV bootstrap could cost ≈ 10³ per slot**, about 10× from the target. The published ≈ 0.48 ms per slot (≈ 1.5·10⁶ cycles) is at full precision and large ℓ. **The question is how far ℓ and precision can be cut for exact small-t BGV workloads.**

Next step: measure the primitives (bench-h1), then build an actual small-ℓ BGV toy with batched refresh to test the 10³ figure.

## Literature on exact (BGV/BFV) bootstrapping cost
- **Digit removal is the bottleneck for large plaintext primes p.** ePrint 2024/115 avoids it: throughput is 1.38–151× that of HElib's Halevi–Shoup bootstrapping for p ∈ {17, …, 65537}, and the p = 65537 bootstrap drops from more than 12 h to under 14 min.
- **BFV bootstrapping via CKKS (ePrint 2024/109):** reports amortized time per coefficient; the table values weren't retrieved.

**Reading.** Exact bootstrapping is still far heavier than CKKS for word-sized p. That points to the *CKKS-as-refresh-engine* route (Bae–Cheon–Kim–Stehlé style, and 2024/109): do exact arithmetic in BGV/BFV slots and refresh through a CKKS-based procedure. This is the most promising engineering route to the ≈ 10³-per-slot refresh in the note-03 estimate.
