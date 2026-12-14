# Unification: "noise-free", "obfuscated gate" and "gate bootstrapping" are one design space

*Research log, 2026-12-14.*

## The observation
Drop unique encodings (note 05 §6(iii)). Then a noise-free scheme is simply:
- a set of bounded-size bit strings, split into hidden classes C₀ and C₁;
- a randomized gate algorithm NAND(c, d) whose output distribution is a fixed distribution D_{NAND(b,b')} over C_{NAND(b,b')}, **statistically independent of which members c, d of their classes were input.**

Call this a **class-preserving re-randomizing gate (CPRG)**. CPRG ⟹ unbounded-depth FHE with exact decryption: by induction, every wire carries a sample of a *fixed* distribution, so nothing accumulates.

There are three known ways to get a CPRG:

| Route | What the gate is | Status |
|---|---|---|
| **Algebraic** (unique encodings, D = point mass) | a ring operation on a hidden-characteristic ring | open; iO-level (YYHK 2018, Altuğ–Chen), note 05 |
| **Obfuscation** (Route A) | iO(Enc ∘ NAND ∘ (Dec × Dec)) with ElGamal-type ciphertexts | exists from iO (CLTV 2015); astronomically slow |
| **Gate bootstrapping** (FHEW/TFHE) | homomorphically evaluate Dec under the bootstrapping key, fused with the gate; output = fresh-noise LWE sample | **exists and is practical**; output noise is fresh and *independent of input noise*; p_fail 2^-128 |

**TFHE gate bootstrapping is already a CPRG**, up to the 2^-128 failure probability: its output noise distribution does not depend on the input noise. In the user's terms, **TFHE is already "free-noise" FHE: noise is present but never accumulates.** The bootstrapping key is, functionally, a *special-purpose obfuscation of the gate* (Route A), made efficient by being an encryption of the secret key, which rests on circular security.

So:
- "Noise-free FHE" in the strong sense (deterministic, unique encodings) = a hidden-characteristic ring = an open problem at the iO / multilinear-map level.
- "Free-noise FHE" in the weak sense (non-accumulating noise) **already exists**. Its only problem is **the cost of the CPRG**, about 10 ms per gate on a CPU core (PBS: n ≈ 900 GGSW external products of N = 2048 polynomials).

## Consequence for the research program
Both goals (noise-free, and near-native speed on CPU) meet at **one question:**

> **What is the cheapest possible CPRG?** That is, the cheapest randomized algorithm that maps any member of an encryption class to a fresh member of the gate-output class, under standard assumptions.

Lower-level questions this opens:
1. **Lower bounds.** Does a CPRG from (R)LWE inherently need Ω(n) sequential external products, i.e., a blind rotation over each secret coordinate? Or can the decryption ⟨a, s⟩ be evaluated homomorphically in fewer than n steps, e.g., by using a key of much lower dimension in a ring setting, or by evaluating ⟨a, s⟩ as a product of few structured factors?
2. **Algebraic CPRGs with randomness.** Look for a hidden-structure algebra where the gate is *algebraic plus a re-randomization by a random element of a hidden subgroup*. This sits between the algebraic route and bootstrapping, without growth, because re-randomization is a group action of bounded size. The cautionary example is Nuida's framework: there the re-randomization h ← N is exactly this, and it fails for the reasons in note 05.
3. **Amortization versus latency.** Amortized bootstrapping (Micciancio–Sorrell 2018; De Micheli–Kim–Micciancio–Suhl 2023) gets quasi-linear cost per bit, but only for *batches*. The latency of a single gate is what matters for "near-native".

## Where I go next
The strong sense stays the north star: a deterministic algebraic gate with zero noise is the only thing that would make FHE cost comparable to native arithmetic. So I keep attacking the HCRE problem. In parallel, CPRG-cost lower and upper bounds (question 1) are the practical lever, so I'm adding that as a second track.
