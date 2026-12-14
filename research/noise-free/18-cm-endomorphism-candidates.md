# Door 1 via CM elliptic curves and endomorphism rings: three quick candidates, all dead

*Research log, 2026-12-14.* Setting: E/Z_N with N = pq (hidden), E with CM by an imaginary quadratic order O. The goal is ring-homomorphic encryption of O/N' (door 1 in ring form).

**C16: module encoding, a ↦ a·P (P ∈ E(Z_N), a ∈ O).**
- Addition is the group law. Multiplication would need αβP from αP and βP: a CDH problem in the O-module E(Z_N).
- If O acts with cyclic structure, that is as hard as DL, so there is no × gate.
- Reading a scalar a from aP, given an endomorphism oracle, is the module DL problem.
- **Dead:** only + (it is a BGN-type additive scheme).

**C17: endomorphism-as-ciphertext, represented by its action on torsion, α ↦ matrix of α on E[M] in a basis (P, Q).**
- Composition multiplies and pointwise addition adds, so this is a ring homomorphism O → M₂(Z/M).
- With a known basis, decryption is linear. With a hidden basis, the ciphertext is the conjugate B⁻¹ρ(α)B.
- **Trace and determinant are conjugation invariants**, and tr ρ(α) = Tr(α), det ρ(α) = Nm(α). For quadratic O, (Tr, Nm) determines α up to conjugation.
- **Dead (MORE-type, B1).**

**C18: endomorphism-as-isogeny-chain, α given by the kernel of a smooth-degree isogeny factorization.**
- Composition (multiplication) is concatenation, so the size grows: not compact (Prop. 1).
- The sum α + β of two isogenies has no compact representation computable without evaluating both on torsion, which collapses to C17.
- **Dead (compactness).**

**General moral.** Endomorphism algebras of CM curves are commutative quadratic orders. Any faithful finite representation exposes the characteristic polynomial (Tr, Nm), which equals the plaintext. Non-commutative (quaternion) endomorphism rings of supersingular curves avoid "Tr determines α", but the reduced norm and trace still leak, and Prop. 9 (composition algebras) applies.

## C19: permuted Reed–Solomon encodings with coordinatewise arithmetic (from the permuted-puzzles literature)
- RS codes are closed under coordinatewise product (degrees add), so "encode m as a permuted, noisy RS codeword whose constant term is m" supports coordinatewise + and ×.
- Three problems:
  1. Degree doubles at each multiplication (leveled only).
  2. The noisy positions accumulate.
  3. Decisively, **homomorphism requires the per-coordinate alphabet to keep its field structure**, so no alphabet permutations. Without alphabet permutation, Christ–Golowich–Gunn–Moitra–Wichs Thm 4.5 distinguishes noisy, index-permuted RS codewords via low-degree annihilating polynomials. Their remark that "the alphabet permutation is necessary" is exactly the obstruction.
- **Dead:** the security mechanism (alphabet permutation) is incompatible with the homomorphism (field operations per coordinate). This is another instance of L5: the plaintext ring is a quotient of a public ring.
