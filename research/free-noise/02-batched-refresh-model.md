# A concrete cost model for slot-batched LWE refresh (own derivation)

*Research log, 2026-12-14. The Liu–Wang PDFs returned 403 on the IACR archive; this is an independent model, not a reading of their paper.*

## Setup
- We hold S LWE ciphertexts (a_j, b_j) ∈ Z_q^{n+1}, with q small (e.g. 2^11), all under the same key s ∈ {0,1}^n.
- Goal: refresh all S at once into fresh LWE ciphertexts with low noise.

**Slot-batched approach.**
1. Pack column i of the matrix A = (a_j) (n vectors of length S) as a plaintext vector. Multiply plaintext × ciphertext with the packed encryption of s_i (each s_i replicated across slots). That gives Σᵢ a_{j,i}·s_i in slot j: **n plaintext-ciphertext multiply-adds, with no rotations**.
2. Compute b_j − ⟨a_j, s⟩ = e_j + Δm_j in each slot, then apply the **rounding function** slotwise. This is EvalMod: depth ≈ log(q·p), with q small (2^11), so depth ≈ 5–6, not 10–12.
3. Re-extract to LWE: a SlotToCoeff transform followed by sample extraction, or **keep the data packed** and never return to LWE.

## Cost per slot (BGV/CKKS with N = 2^16, S = 2^15, ℓ limbs)
- Step 1: n·ℓ·N / S word operations per slot = n·ℓ·2 ≈ 630·4·2 ≈ **5·10³**. These are scalar×vector operations, which vectorize well.
- Step 2: ≈ 6 ciphertext multiplications per slot ≈ 6·ℓ²·log N ≈ 6·16·16 ≈ **1.5·10³**.
- Step 3: SlotToCoeff with ≈ log N rotation levels (BSGS). Each rotation costs ≈ ℓ²·N·log N word operations per ciphertext, which is ≈ 2ℓ²·log N per slot. Over ≈ 16 levels: ≈ 16·2·16·16 ≈ **8·10³** (skip it if the data stays packed).
- **Total ≈ 10⁴ word operations per refreshed LWE ciphertext.** At the CKKS-gate record of 17 µs (≈ 5·10⁴ cycles), this model agrees to within the expected constant factors.

## What it means
- **A refreshed scalar LWE ciphertext costs ≈ 10⁴ word operations, about 1000× cheaper than TFHE PBS (≈ 10⁷).** That is the amortization lever, and it is known (Bae–Cheon–Kim–Stehlé et al.).
- Step 1 dominates and scales with n (the LWE dimension). A **smaller n with larger q** trades key switching for security. Ring-LWE inputs instead of LWE would turn step 1 into a polynomial product: n log n / S per slot.
- **Floor of this paradigm:** ≈ (n + depth·ℓ²·log N) ≈ 10³–10⁴ per refreshed slot. For a refresh every k·L ops, near-native (10 per op) needs k·L ≳ 10³: **about 1000 useful operations per slot between refreshes**, i.e. a lot of free depth, which again comes back to noise growth.

## Takeaway for the end goal
Even with perfect batched refresh, packed FHE needs noise that permits ≈ 10³ operations per refresh at constant ℓ. Additions are cheap (noise grows linearly). **Multiplications are the issue:** each one roughly squares the relative noise unless a modulus-switching step drops a limb.

**This suggests a concrete hybrid design to test, H1:**
- word arithmetic in **BGV slots modulo a small plaintext prime t**;
- additions and plaintext-scalar products are "free";
- ciphertext multiplications are scheduled so that ≈ 1 refresh happens per ~15 multiplications;
- refresh by the batched procedure above.

**Estimated cost per slot-op** for a workload with multiplication fraction f: ≈ (1−f)·(ℓ·N/S ≈ 8) + f·(ℓ²·log N ≈ 256 + refresh/15 ≈ 700). For f = 0.1 that is ≈ 100 word operations per slot-op: **about 10²× native**, the third rung of the ladder. Getting to 10× would need f·(mult + refresh share) ≲ 10, i.e. f ≲ 1% or much cheaper multiplication.
