# Route B's missing AND, recast as a "lift-back" problem

*Research log, 2026-12-14.*

Theorem 11 says the XOR half of strong noise-free FHE is solved, and only by hidden-order groups (Goldwasser–Micali, class groups with genus characters). Everything missing is AND. Every known way to get a *bilinear* operation lands one level up:

| Source of bilinearity | Lands in | Missing "lift-back" |
|---|---|---|
| Pairing e: G₁ × G₂ → G_T (composite order: BGN) | G_T | an efficient map G_T → G₁ preserving exponents (pairing inversion / self-bilinear map) |
| Commutator in a class-2 nilpotent group, e.g. the Heisenberg group H(R): [(a,0,0), (0,b,0)] = (0,0,ab) | the center Z ≅ (R, +) | a map Z → {(a,0,0)}, (0,0,c) ↦ (c,0,0), computable from encodings. Not an automorphism of H(R), since automorphisms fix the center |
| Quadratic functional encryption (pairings; Baltico–Catalano–Fiore–Gay, Wee) | g_T^{f(x)} in G_T, or in the clear | the same: output must re-enter G₁ as a fresh ciphertext |
| Weil pairing on E[n] | μ_n ⊂ F_{p^k}^* | an isomorphism μ_n → E[n]: a DL-type problem |

**Reformulation.** Route B ⟺ a hidden-order class-2 nilpotent group (Heisenberg-type) with an efficiently computable **lift** λ: Z(G) → G/Z(G) that is compatible with the bilinear commutator. Equivalently: a graded structure whose grading collapses (degree 2 ≅ degree 1) *by an efficient map*. In the multilinear-map literature, this is exactly what "self-bilinear" means.

**Observation (why lift-back fails algebraically).** If λ were a homomorphism of algebraic groups (or given by polynomial formulas), then composing it with the commutator gives a polynomial self-bilinear map. Note 05 §4 (rigidity) rules that out. So **λ must be algorithmic**: for instance, built from a reduction procedure (as in class-group composition) or from a search that the structure makes easy.

**A specific question worth time.** Class groups Cl(Δ) carry the **genus-theory pairing**, and Rédei symbols / Rédei matrices give bilinear and trilinear data on the 2-part and 4-part of class groups, computable from the discriminant's factorization. For our purposes:
- Is there a *public* bilinear map on Cl(Δ)[2^∞] (the 2-power part), computable **without** factoring Δ, that lands in Cl(Δ) itself?
- Rédei symbols are trilinear objects on discriminant factors, and the theory of 2^k-ranks (Smith's 2017 work on 2^∞-Selmer and class groups) studies such pairings.
- **Risk:** all known such pairings need the factorization of Δ, which is the trapdoor, and are thus private, not public.

**Next action.** Read up on Rédei symbols and the structure of the 2-part of class groups, to see whether any *public* (factorization-free) bilinear operation on Cl(Δ) exists. If the 4-rank pairing could be computed publicly on encodings, it would give exactly an AND on Goldwasser–Micali-type class-group ciphertexts.

**Result (2026-12-14):** Rédei matrices, which give the 4-rank of Cl(Δ), have entries that are Legendre symbols among the **prime factors of Δ** (Rédei–Reichardt; e.g., arXiv 2608.00387, 1803.02056). So the 2-part pairings are **private** (trapdoor) data, not public operations. **The class-group lift-back is closed** as far as known theory goes.

**Note:** an efficient discrete log *always* leaks a hidden order. A DL oracle on h = g⁻¹ returns x ≡ −1 (mod n), so n | x + 1, and a gcd of a few such values gives n. So "CDH easy, order hidden" needs CDH easy **without** DL easy. No known group has that, and for known order Maurer–Wolf says CDH ≈ DL. This is the precise mathematical gap.

## Orlandi 2026 (ePrint 2026/3098): CDH easy, DL hard (known order) [abstract via search]
From any cyclic group of prime order p, Orlandi builds a cyclic group of order p² in which **CDH is easy and DL is exactly as hard** as in the original group. This is the first separation answering the question Ivanyos–Joux–Santha raised.

**Likely mechanism (my reconstruction; verify).** Exponent x = a + p·b mod p², encoded as (a, g^b): the low part is in the clear, the high part hidden.
- (a + pb)(a′ + pb′) ≡ aa′ + p(ab′ + a′b) (mod p²).
- The hidden part of the product is (g^{b′})^a · (g^b)^{a′} · g^{carry}, which is computable because a and a′ are public.

The exponent ring is a **square-zero extension** R = A ⊕ I with I² = 0. Multiplication is easy because the hidden part I is nilpotent and only meets the public part A.

**Lemma L6 (nilpotent hiding can't hide a bit).** Every ring homomorphism R → F₂ kills the nilpotent ideal I, so it factors through A. If A is public (as it must be, for the cross terms to be computable), decryption is public.
- More generally, a homomorphic bit has to live in the **semisimple** quotient R/rad(R). Hiding that requires the hidden-characteristic structure (note 05).
- **So the Orlandi mechanism doesn't give Route B,** though it is the first natural "CDH easy, DL hard" group.
- **Open variant:** iterate (nilpotent towers), or combine with a *hidden-order* A. If A = Z_n with n hidden and a ∈ A encoded in a hidden-order group, the cross terms need a^·-exponentiation by the *encoded* a, which is CDH in A again. Circular.
