# The funnel: every noise-free route so far needs a ring with hidden characteristic

*Research log, 2026-12-14. Follows notes 02–04.*

## 1. Literature identification
The object I called **HCRE** (hidden-characteristic ring encoding, note 03 §4) has a name in the literature.

- **Yamakawa–Yamada–Hanaoka–Kunihiro, "Generic hardness of inversion on ring and its relation to self-bilinear map"** (ePrint 2018/463; TCS 820, 2020, pp. 60–84) [abstract-level, via search snippets; full text blocked here]:
  - They extend the generic ring model to rings of **unknown characteristic**.
  - They prove that inverting a prime c in a ring ≅ Z_p, with p a random hidden prime, is generically hard, assuming unbalanced factoring is hard.
  - They build a **self-bilinear map from such a ring** and prove multilinear CDH for it, assuming inversion is hard.
- **Altuğ–Chen (arXiv 1810.00022):** self-bilinear maps without auxiliary input / rings with infeasible inversion are **open even assuming iO**.
- **Search (2026-12):** no concrete instantiation found up to now. Gupta, arXiv 2609.10596 (Sep 2026), treats unit inversion in group rings F[G], but with a *public* characteristic, so it doesn't apply.

**So:** noise-free FHE via Route B ⟸ a *concrete* ring with infeasible inversion / hidden characteristic, encoded compactly, plus a hidden index-2 ideal. This is a recognized open problem in its own right. Our contributions on top of it:
- (a) the reduction to **noise-free FHE** (note 02 §3), which I haven't seen stated in this literature;
- (b) the parity-decision generic analysis (note 03 §1).

Caveat noted in the literature: in a ring with a self-bilinear map, **DDH is easy**, so only computational or other decisional assumptions can hold. Our assumption, deciding the parity of the hidden exponent, is not DDH. The generic analysis in note 03 §1 covers it.

## 2. The funnel, made general (Mal'cev algebras)

**Setting.** Ciphertexts are elements of a finite algebra Q (a group, a quasigroup, a ring, any algebra with a Mal'cev term), with public operations and unique encodings. Decryption is the quotient by a hidden congruence θ with Q/θ = T, where T is functionally complete (e.g., A₅).

**L4 (abelian congruences leak).** If θ is an *abelian* congruence in the sense of commutator theory (for groups: an abelian kernel; for quasigroups: a kernel that is affine over an abelian group), then the term operations restricted to a θ-class are affine. This gives term identities s = t, built from **known exponents and arities**, that hold whenever the variables range over a class, yet fail across classes in T.
- Example: the medial law (xy)(zw) = (xz)(yw) for isotopes of abelian groups.
- Evaluating s(c, k…) =? t(c, k…) with known encryptions k reveals the class of c.

This is the uniform reason C2, C5 and the quasigroup variant below all fail.

**Consequence.** θ must be non-abelian, and by induction on a chief series, the classes must involve **non-abelian simple sections of size up to 2^s that are themselves hidden**. By CFSG, a simple section of order ≤ 2^s is one of:
- alternating A_M with M = O(s/log s): small explicit degree, recognized constructively in polynomial time (black-box recognition of A_n);
- sporadic: constant size;
- Lie type over F_q: with q public, classical black-box algorithms work once element orders are computable, which follow from the known |G(q)|. So **q (the characteristic) must be hidden** and encoded *non-algebraically* (Prop. 3, L3).

**Therefore:** every compact noise-free algebraic scheme with unique encodings needs a compact non-algebraic encoding of a **finite field (or ring) of hidden characteristic**, or of a Lie-type group over one. That is the YYHK object. ∎ (heuristic: it relies on black-box recognition results for alternating and Lie-type groups, applied in hidden-congruence form)

## 3. Two more candidates, both dead

### C6. Isotopes with one-way twists: x∗y = σ(x)·τ(y) over G̃ = A₅ × H, with σ, τ trapdoor permutations (RSA powers on H)
- **Idea:** keep division hidden, so Albert's loop-isotope theorem can't recover the group.
- **Dead by L4:** the H-part of any term is ∏ hᵢ^{poly(e,f)}, so the medial law (x∗y)∗(z∗w) = (x∗z)∗(y∗w) holds on H but fails on A₅.

### C7. Eigenvector schemes over Z_N: sC = (m + 2r)s mod N, plaintext m = eigenvalue mod 2
- **Dead:** reduce mod the plaintext modulus. If 2 | N, then sC ≡ m s (mod 2) is linear: known encryptions give s mod 2 by linear algebra (B1).
- If instead 2 ∤ N, there is no ring map Z_N → F₂ at all, so the plaintext modulus must divide the public modulus.
- **General lesson (L5):** the plaintext ring must be a quotient of the ciphertext ring. If the ciphertext ring is public (Z_N), then so is the reduction map. Hence, again, the characteristic must be hidden.

## 4. Algebraic rigidity: why algebraic groups can't supply the AND gate
A bilinear morphism of commutative algebraic groups G × G → G, with G connected, gives a homomorphism G → Hom(G, G).
- **Tori and abelian varieties:** Hom(G, G) is discrete (étale), so the image of the connected G is trivial, and the map is zero.
- **Vector groups G_a^k:** bilinear maps exist, but the structure is linear, so Smith normal form recovers it (Prop. 5).
- **Pairings:** e: E[n] × E[n] → μ_n land in a *different* group. That gives one level of multiplication (BGN-style), not closure.

**So self-bilinear maps can't be polynomial (algebraic) maps on algebraic groups.** They must come from *algorithmic* structure, the way class-group composition (forms, with reduction) is algorithmic rather than given by polynomial formulas. Cf. Boneh–Silverberg (ePrint 2002/080) on the difficulty of multilinear maps from algebraic geometry.

## 5. What a solution must look like (design constraints so far)
A noise-free FHE via this funnel needs a family of finite rings R ≅ Z_n with:
1. compact canonical encodings (bit strings);
2. +, ×, = computable by *algorithms that are not polynomial maps over any public ring* (§4, Prop. 3, Prop. 5);
3. n hidden, with every prime factor of the odd part large and RSA-safe (note 03 §1);
4. a hidden index-2 ideal, given n = 2m;
5. no growth (growth = noise).

Every known compact algorithmic structure with hidden order (class groups, RSA groups, isogeny graphs over Z/N) supplies **+ only**. Finding an algorithmic **×** is the whole problem.

## 6. Next directions
- **(i) Is there a barrier?** Try to prove that any hidden-characteristic ring encoding implies something believed impossible, or derive it from iO without growth. If HCRE ⟸ iO with compact auxiliary data is impossible, that is itself a result.
- **(ii) Ideal-class *monoids*/rings:** the set of ideals of an order is a *semiring* under + (ideal sum) and × (ideal product), with reduction. Ideal sum is gcd-like and idempotent, not a group, so useless as written. But look for other algorithmic structures carrying two operations: Burnside rings, representation rings, Grothendieck rings of categories whose objects have hidden invariants.
- **(iii) Change the shape:** drop unique encodings (ciphertexts = equivalence classes, no public equality). Black-box group and ring algorithms then lose their equality oracle. Danger: hidden equivalence is what "noise" is, in the general sense. Check whether "non-unique but non-growing" is possible: the encoding set stays bounded because every operation includes a canonical *re-randomization*, not a reduction.

## 7. More attempts at the missing × (all dead)

### C8. Chebyshev / Lucas encodings
- **Construction:** encode a as T_a(x₀) mod N. Addition comes from T_{a+b} + T_{a−b} = 2T_aT_b (needs T_{a−b}, i.e., a "differential addition chain", workable with bookkeeping). Multiplication comes from T_{ab} = T_a ∘ T_b.
- **Dead:** computing T_{ab}(x₀) from T_a(x₀) and T_b(x₀) is exactly CDH for the Chebyshev action, which is as hard as DLP in the associated torus. The composition law needs a *known* index. **Every "exponent" structure has this shape: × in the ring = CDH in the group.**

### C9. Module encodings α ↦ α·P (O-module structure of E(Z/N), with O = End E)
- **Construction:** addition is point addition. Multiplication α·β·P = α(β·P) needs α as an endomorphism, which means recovering α from α·P: a discrete log over the module.
- **Dead:** same CDH obstruction as C8.

### C10. Plaintext in F_p, p a hidden factor of a public N; ciphertext c ∈ Z_N with c ≡ m (mod p)
- **Construction:** ring operations in Z_N are exact and noise-free. This is the classic Rivest–Adleman–Dertouzos family, revived many times.
- **Dead:** any two ciphertexts of equal plaintext give c − c′ ≡ 0 (mod p), so gcd(c − c′, N) = p. Wrapping Z_N in a polynomial ring Z_N[x]/(f) with a hidden root-evaluation map fails through resultants (gcd(Res(c, f), N) = p), or through polynomial gcd if N is prime (B2).

**Pattern:** any *public* ring that surjects onto the plaintext ring exposes the kernel through norms, resultants or gcds. HCRE must have **no public ambient ring** at all.
