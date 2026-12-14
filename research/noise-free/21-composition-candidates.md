# Plan items S1 and S2 (composition of maps): both fall into the known funnel

*Research log, 2026-12-14.*

Note 11 proposed two sub-targets for track S. The hope: get the product of exponents from **composition of maps**, not from logs.
- **S1:** encodings that are maps φ_a with φ_a ∘ φ_b = φ_ab.
- **S2:** Drinfeld modules: additive (linearized) polynomials under composition, modulo a hidden ideal.

Both fail for structural reasons.

## S2: linearized polynomials are matrices
- In characteristic p, the F_q-linear maps of F_{q^n} are exactly the linearized polynomials Σ_{i<n} c_i x^{q^i}. So F_{q^n}{τ}/(τ^n − 1) ≅ End_{F_q}(F_{q^n}) ≅ M_n(F_q). Composition and addition are just matrix product and matrix sum.
- An encoding through the Carlitz action, Enc(x) = U φ_x U⁻¹ (x ∈ F_q[T]/(f)), is therefore **matrix conjugation**. It is compact and closed under + and ×, but:
  - **Trace / power-sum attack:** tr(Enc(x)^k) = Σ_i x(θ_i)^k, where θ_i are the eigenvalues of φ_T. The power sums give the multiset {x(θ_i)}, and from it x. (If f is secret, the characteristic polynomials of a few encodings still give the algebra's structure.)
  - It is deterministic, so Theorem 7 (note 07) bounds it to ≤ n keys. Adding randomness to the matrix brings noise back (notes 08–10).
- **A hidden characteristic is impossible here:** x ↦ x^p is additive only when the characteristic p is the ring's characteristic, and evaluating τ needs p. Over Z/NZ with hidden factors there is no Frobenius to compose.

**Status: dead** (linear algebra over F_q; the dimension-count attack R4 and Theorem 7).

## S1: maps that compose to products of indices
- **Typical family:** Dickson/Chebyshev polynomials over Z_N, T_a ∘ T_b = T_ab, with encoding Enc(a) = T_a(x₀) for a secret x₀.
- **Composing with a known index** b, T_b(Enc(a)) = Enc(ab), is scalar multiplication: exponentiation by a known exponent.
- **Combining two encodings** multiplicatively: T_a(x₀)·T_b(x₀) = (T_{a+b}(x₀) + T_{a−b}(x₀))/2. A product of encodings is the group law on indices, so it gives **+**. Getting Enc(ab) from Enc(a) and Enc(b) is CDH in the underlying torus ⊂ (Z_N[√d])*. That is door 1 again, in the same cyclic-group setting as note 19.
- **The same holds in general:** a compact family {φ_a} closed under composition, with a hidden index, is a commutative monoid action. The index product comes only from composing with *known* maps. Combining two *unknown* maps into φ_ab needs exactly the bilinear operation we lack (lesson L8 in note 20: closure).

**Status: dead** (it reduces to CDH in a cyclic group, i.e. door 1 itself).

## Lesson L9
"Composition gives multiplication" holds only when one factor is a public map. For two secret encodings, composition and evaluation both act through one group law. The product of two hidden indices needs a self-bilinear map, whatever the representation (matrices, polynomials, isogenies or group elements). That is consistent with notes 16, 19 and 20.

## Literature check (2026-12-14)
- A web search for 2025–26 self-bilinear-map constructions found nothing newer than the iO-based line:
  - Yamakawa–Yamada–Hanaoka–Kunihiro (CRYPTO 2014 / Algorithmica 2017): e(g^x, g^y) = g^(2^k·xy) on QR_N^+ with auxiliary information, from iO plus factoring;
  - the one-way-encoding variants (ePrint 2015/747).
- The known-order impossibility still holds: a self-bilinear map on a group of known order makes CDH easy.
- Door 1 stays exactly where note 19 left it.
