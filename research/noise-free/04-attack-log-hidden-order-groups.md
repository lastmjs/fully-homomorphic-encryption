# Attack log: non-solvable groups of hidden order

*Research log, 2026-12-14. Goal from note 02, Prop. 4: a finite non-solvable group G̃ with hidden order, a non-linear encoding, and a hidden quotient onto A₅, for Nuida/Barrington-style noise-free FHE (classical security). Each candidate is followed by the attack that kills it.*

Requirement recap:
- **Nuida:** no compression functions exist over solvable groups, so A₅ (or another non-abelian simple group) must sit on top.
- **Kernel N = ker(G̃ → A₅):** must satisfy no *usable* law that G̃ violates.
- **Encoding:** must not expose the A₅ coordinate.

---

## C1. Generalized dihedral group of a class group, Cl(Δ) ⋊ C₂
- **Construction:** encodings (form, bit). Inversion of forms, (a, b, c) ↦ (a, −b, c), is public. Order hidden, non-abelian.
- **Dead:** the group is solvable, so it has no A₅ quotient and no compression functions (Nuida 2208.02468, Thms 1–2).

## C2. Wreath product Cl(Δ) ≀ A₅ = Cl^5 ⋊ A₅
- **Construction:** elements (v, π) with v ∈ Cl^5 and π ∈ A₅ acting by permuting coordinates. Non-solvable, with the hidden-order abelian part from class groups.
- **Dead (explicit π):** the quotient is visible in the encoding.
- **Dead (π hidden by any encoding supporting multiplication and equality):**
  - **Power attack:** A₅ has exponent 60, so x^60 always lies in the base group Cl^5 (abelian).
  - **Commutation test:** a challenge y is in the kernel Cl^5 iff y commutes with x^60 for random x. A non-kernel y permutes coordinates, so y·x^60·y⁻¹ ≠ x^60 with high probability.
  - Cost: two exponentiations and one equality test.
- **General lesson (L1):** if the kernel N has a law w (here, commutativity) and G̃/N has *known* exponent e, then w(x₁^e, …) = 1 for all x ∈ G̃, and testing w(y, x^e, …) = 1 distinguishes kernel elements. **The kernel must not satisfy any law w that some element outside it violates when combined with e-th powers.** For abelian or solvable kernels (laws like [x, y] = 1, or iterated derived-series words), this always fails.

## C3. N = Cl ≀ A₅ (non-solvable kernel), G̃ = N × A₅, decryption = second coordinate
- **Attempt:** the laws of N now include [x^60, y^60] = 1 (since x^60 lies in the abelian base Cl^5).
  - In G̃: for g = (n, σ), g^60 = (n^60, 1), so [g^60, h^60] = 1 holds on all of G̃.
  - The law is satisfied everywhere and doesn't distinguish. L1 doesn't fire.
- **But the encoding problem is untouched.** An element of N × A₅ must be encoded so that multiplication is public and the second coordinate is hidden:
  - **Product action on 25 points with a secret relabeling (A₅ × A₅ ≤ S₂₅):** dead. Block systems of a permutation group are computable in polynomial time (Atkinson's algorithm), so the 5×5 grid structure, and the coordinate, come back.
  - **Any explicit permutation or matrix representation of the A₅ × A₅ part:** dead, by block systems or Prop. 3 (polynomial invariants) respectively.
- **Lesson (L2):** the plaintext quotient A₅ must be **entangled with the hidden-order part** in the encoding itself. It can't be carried as a separate small explicit coordinate, even under a secret relabeling. Small explicit components are recovered by standard permutation-group algorithms.

## C4. Non-abelian groups of Lie type over a ring of hidden structure, with non-linear encoding
- **Idea:** SL₂(Z/NZ) ≅ SL₂(F_p) × SL₂(F_q) has hidden order and is non-solvable. Matrices leak through gcd (Prop. 3), so encode elements non-linearly. For instance, through the action of SL₂(Z/NZ) on level structures of elliptic curves (bases of E[N]), or on modular curves X(N).
- **Status: open, not yet attacked.** Obstacles:
  - computing with E[N] over Z/NZ without the factorization needs points over extension rings, which may not be computable;
  - any encoding from which matrix entries can be recovered (traces, characteristic-polynomial coefficients) falls to Prop. 3.
- This is the most promising lead in this family. It is Nuida's "non-artificial" construction in the form of **SL₂ acting on something non-linear over an RSA modulus**, in the spirit of Altuğ–Chen's isogeny-graph encoding of class groups.

---

### C4a. Möbius action of PSL₂(Z/NZ) on P¹(Z/NZ)
- **Encoding:** g ↦ (g·0, g·1, g·∞). Three images determine the linear fractional map.
- **Dead.** The three images determine the projective matrix up to scalar, so the invariant tr²/det is computable from the encoding. On the kernel of reduction mod p (scalar matrices mod p), tr²/det ≡ 4 (mod p). Then gcd(tr²/det − 4, N) = p (Prop. 3).
- **Lesson (L3):** an encoding of the form "g ↦ images of a few base points under a faithful action" lets the attacker rebuild the group element as a map. To compose encodings at all, you need to be able to apply g, so you hold the map, and any algebraic action exposes polynomial invariants. **A non-linear encoding must also be non-algebraic over Z/N in its group-law formulas, or composition has to go through a hidden-structure trick like Altuğ–Chen's gcd of modular polynomials, whose costs grow.**

## Running list of general lessons
- **L1 (law + known quotient exponent):** abelian or solvable kernels are distinguishable.
- **L2 (explicit small coordinates):** a hidden relabeling of a small structure is recovered by block-system and permutation-group algorithms.
- **Prop. 3 (polynomial invariants over Z/N):** gcd leaks the factor.
- **Prop. 5 (linear additive encodings):** Smith normal form leaks the order.
- **L3 (actions with algebraic formulas over Z/N):** invariants leak through gcd.
- **Growth equals noise:** every known encoding that achieves the missing operation (YYHK self-bilinear map, Altuğ–Chen composition) grows under composition.

## Next
1. Work out C4 concretely: what non-linear objects over Z/NZ does SL₂(Z/NZ) (or PSL₂) act on efficiently and canonically without the factorization? Is the action computable, and is the encoding unique?
2. Check whether L1 has a converse: if N has no law that fails outside it under e-th powers, is the kernel decision then generically hard?

---

## Proposition 6: compact group schemes have only polynomially many possible keys
*Let G̃ be the finite group generated by ciphertexts, with |G̃| ≤ 2^s (Prop. 1), and let decryption factor through an epimorphism G̃ → A₅. Then G̃ has at most k ≤ s / log₂ 60 ≈ s/5.9 normal subgroups with quotient A₅. So there are at most 120k ≤ 20s epimorphisms G̃ → A₅ (|Aut A₅| = 120).*

Proof: let N₁, …, N_k be distinct normal subgroups with G̃/N_i ≅ A₅. Because the quotients are non-abelian simple and the kernels are distinct, the natural map G̃ → ∏ G̃/N_i is onto. (Standard: a subdirect product of non-abelian simple groups with pairwise distinct kernels is the full direct product.) So 60^k ≤ |G̃| ≤ 2^s. ∎

The same bound, up to constants, holds for any fixed non-abelian simple target and for Nuida's E ⊇ Enc(F₂) with simple composition factors on top.

**Consequences:**
1. **The secret in a compact group scheme carries only O(log s) bits.** Which A₅-quotient it is can be guessed among at most 20s candidates.
2. Security can't rest on a large key space. It has to come entirely from the hardness of *evaluating* the canonical quotient maps of the public group G̃, a structure-computation problem like factoring, where the secret is determined by public data.
3. With unique encodings, a classical attacker who has an order oracle, and any quantum attacker, can compute these quotients (Props. 2 and 4). **Classical security therefore has to come from a hidden group order, and nothing else.**

## C5. A₅ × H with H abelian of hidden order (e.g., a class group), decryption = projection to A₅
- **Dead.** Commutators kill H: [x, y] = ([σ, τ], 1). For a challenge c = (σ, h), the element [c, y] is trivial for every y iff σ = 1. A zero-cipher fails to commute only when σ ≠ 1, which reveals it. This is L1 again: the kernel 1 × H is abelian, so its elements commute with everything modulo the A₅ part.
- **Lesson:** the hidden-order part must be **non-abelian and perfect** (equal to its own commutator subgroup), so that commutators can't strip it away. Hidden-order non-abelian perfect groups are Lie-type groups over hidden-order rings such as SL₂(R). That needs a compact ring encoding with hidden characteristic, the HCRE of note 03.

## Funnel: two routes, one missing object
- Route B (self-bilinear map on a hidden-order group) **needs an HCRE.** An encoding of Z_{2m} in the exponent with multiplication is exactly a self-bilinear map.
- The group route (Nuida-style, classical security) **needs a non-abelian perfect group of hidden order**, which is SL₂ or another Lie-type group over a hidden-characteristic ring, which needs an **HCRE**.
- Known ring encodings fail:
  - residues reveal n;
  - linear normal forms fall to Smith normal form (Prop. 5);
  - algebraic actions over Z/N fall to gcd (Prop. 3, L3);
  - integers without reduction grow, and growth is noise;
  - publishing a multiple of the order breaks the scheme. Even after dividing out powers of 2, c^{M'} with M' the odd part reveals b.

> **Central open object: a compact encoding of the ring Z_n, with n hidden, with efficient public addition, multiplication and equality.** Both the group route and Route B reduce to it. Constructing one gives noise-free FHE (Route B, generically sound per note 03 §1).
