# State of the noise-free program and plan (2026-12-14)

## What exists
- **Noise-free FHE that I cannot break, but not my invention and not efficient:**
  - CLTV (TCC 2015): re-randomizable encryption (ElGamal) plus probabilistic iO of the NAND re-encryption gate;
  - iO from well-founded assumptions (Jain–Lin–Sahai 2021: LPN over F_p, SXDH on pairings, PRG in NC⁰);
  - ciphertexts are single ElGamal pairs: compact, exact, unbounded depth;
  - classical security only (SXDH), and astronomically slow.
- **Free-noise (non-accumulating) FHE:** TFHE / FHEW gate bootstrapping. About 10 ms per gate on a CPU core.

## What notes 02–10 proved or established (summary)
1. Compact ⇒ finite structure (Prop. 1); deterministic ⇒ at most n keys (Thm 7, Foster); quantum period-finding breaks unique-encoding groups and rings (Prop. 2).
2. Non-growing noise ⇒ uniform on a hidden subgroup (Thm 10, Kawada–Itô). Unbounded XOR ⇒ hidden-order group, or a refresh (Thm 11).
3. Low-degree algebraic AND ⇒ an algebra norm (Prop. 9, Schafer–McCrimmon) ⇒ B2. Character-based decryption ⇒ XOR only (Thm 12, Weil).
4. Every candidate C1–C11 is broken, along with the relaxations R1–R4.
5. **The single remaining algebraic gap:** a group with **easy CDH, hidden order, and not-easy DL** (equivalently a self-bilinear map, or a ring with hidden characteristic). Open even assuming iO (YYHK 2018; Altuğ–Chen 2019).

## Plan
**Track S (strong noise-free; the north star).** Search for structures with easy CDH without easy DL. Concrete sub-targets:
- S1. "CDH via a different mechanism": structures where the product of exponents comes from **composition of maps** rather than from computing logs. E.g., groups of the form Aut(X) where exponentiation by a is a map φ_a that can be composed. Composition φ_a ∘ φ_b = φ_{ab} is easy if maps are encoded as **compact canonical objects closed under composition**. Need: Enc(a) := φ_a with compact canonical form, φ_a + φ_b also computable, and the order hidden. Candidates to check: endomorphism rings of hidden-order objects with compact canonical endomorphism encodings (Drinfeld modules? polynomial composition rings modulo a hidden ideal?).
- S2. Look at Drinfeld modules over F_q[T] modulo a hidden ideal. The Carlitz module gives a ring action of F_q[T] by additive polynomials, and composition of additive (linearized, p-) polynomials is a non-commutative ring operation. Is there a hidden-characteristic version?
- (S1 and S2 were examined in note 21: both dead.)
- S3. Keep the attack bench: every candidate must be attacked against B1–B8, L1–L5, Thms 7, 10–12, Prop. 9, and the dimension-count attack (R4).

**Track C (free-noise; needed for the near-native goal).** The cost of the CPRG. Lower and upper bounds on the work and latency of one gate refresh from (R)LWE.
