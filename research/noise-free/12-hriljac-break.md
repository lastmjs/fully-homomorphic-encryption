# Breaking Hriljac's affine-automorphism groups and multilinear maps (arXiv 2011.03779)

*Research log, 2026-12-14. Code: [attacks/hriljac_interpolation.py](attacks/hriljac_interpolation.py).*

## Why it mattered
Hriljac encodes F_p (as a cyclic group of order p) as the F_p-points of a rational curve D = θ(ρ(𝔸¹)) ⊂ 𝔸ⁿ:
- ρ is a linear immersion of the line;
- θ = λ₁ ∘ τ ∘ λ₂ is a secret tame automorphism (triangular τ of degree d, linear λᵢ);
- the group law and a k-linear map μ(P₁, …, P_k) = σκ(∏ ρ⁻¹θ⁻¹(Pᵢ)) are published as polynomial systems.

Choosing the target group equal to the source makes this a **public self-bilinear map with no noise and no growth**: a ring encoding of F_p with public + and ×. That is exactly the object Route B′ needs (with known characteristic). Used that way, it would give **noise-free FHE**:
- bits are 0/1 ∈ F_p;
- XOR = x + y − 2xy, AND = xy, as public polynomial maps on points of D;
- decryption = ρ⁻¹θ⁻¹.

The paper argues hardness through multivariate inversion of θ.

## The break (lemma L7: polynomially parametrized encodings fall to interpolation)
Every coordinate of the encoding t ↦ θ(ρ(t)) is a **univariate** polynomial fᵢ(t) of degree e ≤ d^{n−1}.
1. The public group law gives the encodings of known multiples k·P₀ (double-and-add), so the attacker has e + 1 pairs (k, Enc(k·t₀)).
2. Lagrange interpolation gives gᵢ(k) = fᵢ(k·t₀) for every coordinate.
3. For a challenge X = Enc(s·t₀), find the roots of g₁(k) − X₁ (degree e, by Cantor–Zassenhaus) and keep the root consistent with all coordinates. This returns s.

Cost: poly(e, n, log p). **The public group law contains θ∘ρ composed with θ⁻¹, so its degree is at least e. So the attack is polynomial in the size of the public key, whatever d and n are.** The multilinear map and its discrete-log variants fall the same way. The attack never inverts θ as a multivariate map: it works only along the curve, where everything is univariate.

**Experiments (single run each, seconds):**

| p | n | d | e | result |
|---|---|---|---|---|
| 1801 (the paper's example size) | 3 | 2 | 4 | discrete log recovered |
| 2³¹ − 1 | 4 | 2 | 8 | recovered |
| 2⁶¹ − 1 | 5 | 2 | 16 | recovered |

## General lesson L7
> **Any encoding of (F_p, +) as the image of a polynomial curve t ↦ f(t) of degree e is invertible in poly(e) time, given e + 1 encodings of known elements.**

This makes the rigidity statement of note 05 §4 concrete: encodings of the additive group with hard DL can't be polynomial in the plaintext. Usable encodings have to be **transcendental in t** (exponential-type, as in gᵗ, elliptic-curve points [t]P, class-group powers). For those, × is CDH. The obstruction is intact.

**Status:** I haven't found published cryptanalysis of arXiv 2011.03779 (v1 only, 2020), though my search wasn't exhaustive. This attack may be new. Worth a short write-up.

## Theorem 13 (trichotomy for algebraic encodings, after Weierstrass)
Suppose an encoding Enc: Z_n → (points of a variety) has an **algebraic addition law**, Enc(t + u) = A(Enc(t), Enc(u)) with A a rational map. Then the encoded group is (a subgroup of) a commutative algebraic group. Its one-dimensional building blocks, by the classification that parallels Weierstrass's theorem on functions with algebraic addition theorems, are:
1. **additive G_a:** Enc is polynomial or rational in t, so L7 breaks it (interpolation plus root finding);
2. **multiplicative G_m (tori):** Enc(t) = gᵗ; × is CDH, and **no algebraic multiplication law exists**, since Hom(G_m ⊗ G_m, G_m) = 0 (rigidity, note 05 §4);
3. **elliptic / abelian varieties:** Enc(t) = [t]P; × is CDH, again with no algebraic law (End is discrete).

Higher-dimensional commutative algebraic groups are built from these (unipotent, torus and abelian parts; Chevalley), and the obstructions carry over: unipotent parts are polynomial, hence interpolable; the other parts are rigid. **So no algebraic encoding gives both + and × with hard extraction.** Route B′ needs a **non-algebraic (algorithmic)** additive structure with a × law.

## C12. Galois action on class groups (dead: Zech)
- **Construction:** K a number field with a large cyclic Galois group ⟨σ⟩, acting on a cyclic class group Cl(K) ≅ Z_n with σ acting as multiplication by a. Encode x = a^j (mod n) as the pair (g^x, j).
  - × is native: (g^{xy}, j + k), with g^{xy} = σ^k(g^x).
  - + is native in the first component, g^{x+y} = g^x · g^y. But the second needs j″ with a^{j″} = a^j + a^k (mod n): a **Zech logarithm** mod n, i.e., DL.
- **Dead:** sums lose their multiplicative representation (the "one native operation" principle again, note 03 §7.1). There's also a computational problem: Galois actions on class groups of large-degree fields aren't computable compactly.
