# Door 1 is the Verheul isomorphism (pairing inversion) at composite order

*Research log, 2026-12-14.*

## Statement
Let G = ⟨g⟩ ⊂ E(Z_M) have squarefree order N with hidden factorization (BGN setting), with a pairing e: G × G → G_T ⊂ (Z_M[ζ])^*, |G_T| = N.

**Claim.** An efficient homomorphism ψ: G_T → G that is an isomorphism gives door 1: a self-bilinear map.
- **Proof:** Ê(x, y) := ψ(e(x, y)). Then Ê(g^a, g^b) = ψ(e(g, g))^{ab} = g^{c·ab} with c := log_g ψ(e(g, g)), a unit mod N.
- Route B uses e_c(x, y) = g^{c·ab}, and encoding plaintexts as a·c⁻¹ absorbs c (YYHK's definition allows the constant).
- Conversely, a self-bilinear map on G gives a "pairing" G × G → G with the identity as ψ.

## Literature: Verheul's theorem and pairing inversion
- **Verheul (EUROCRYPT 2001, JoC 2004):** for supersingular curves, the existence of an efficiently computable isomorphism from G_T back to G would make **CDH easy in both G and G_T**. This was offered as evidence that such isomorphisms don't exist, since CDH in F_{p^k}^* subgroups is believed hard.
- **Galbraith–Hess–Vercauteren, "Aspects of pairing inversion" (IEEE-IT 2008) and follow-ups:** pairing inversion is believed hard and is studied as a reduction target.
- **For door 1 that "evidence" is the goal.** We *want* CDH easy, and the open question is whether DL stays hard. In prime order, easy CDH plus Maurer's reduction gives DL ≈ CDH with an auxiliary curve (Boneh–Lipton / Maurer–Wolf), so DL becomes easy. At **composite order with hidden factors**, Maurer's reduction needs a smooth auxiliary group order modulo the unknown p, which is ECM-hard (Prop. 14). So composite order is where a Verheul map could be useful.

## What this buys
- A precise, well-studied **mathematical** formulation of door 1: invert a pairing efficiently (find ψ) at composite order while keeping DL hard.
- Known approaches to pairing inversion (exponentiation inversion, Miller inversion) are all believed infeasible in prime order. Composite order adds unknown-factor constraints but no new tools.
- **New angle:** ψ need only exist *for a specially constructed curve with trapdoor*, and its evaluation algorithm may be published (obfuscated or structured). That gives "trapdoor pairing inversion": the keyholder knows the factors and builds ψ via CRT, and the published ψ must not leak them. **This is equivalent to the door-1 problem (Route B′) and inherits its iO-hardness status (YYHK).**

**Status:** a reformulation, not a solution. It does link door 1 to an established cryptanalytic problem (pairing inversion), so any future pairing-inversion breakthrough feeds directly into noise-free FHE.

## ψ cannot be algebraic (consistent with Thm 13)
Take embedding degree 1, so N | p − 1 and G_T = μ_N ⊂ G_m(F_p) and G = E[N] ⊂ E(F_p) (and the same over Z_M via CRT). Any morphism of varieties G_m → E is constant: a rational curve maps to a genus-1 curve only constantly (Riemann–Hurwitz / Lüroth). So **ψ cannot be a rational map.** Restricted to the finite set μ_N, ψ is some function, interpolable by polynomials of degree up to N, which is exponential.

So a Verheul map must be **algorithmic, not algebraic**. That matches Theorem 13 (algebraic encodings fall into the G_a / G_m / elliptic trichotomy) and constraint 1 of note 16. The same argument rules out any "nice formula" ψ. For higher embedding degree, ψ: μ_N ⊂ Res(G_m) → E is likewise constant on the torus component as a morphism (tori are rational), so the conclusion holds for any k.

## Pairing-inversion literature check (2026-12-14)
- **Galbraith–Hess–Vercauteren (ePrint 2007/256):** pairing inversion is hard by all known approaches.
- **Chang–Hong–Lee–Lee (ePrint 2013/313):** for typical pairing-friendly parameter families, inverting a generalized ate pairing reduces in polynomial time to *exponentiation inversion*: extracting the final-exponentiation root.
- **Satoh (ePrint 2026/1049, preprint):** reduces generalized pairing inversion on certain curves to root-finding in the affine coordinate ring. For supersingular curves, the number of root-finding calls heuristically scales with the 2-adic valuation of q + 1.
- **None of these addresses composite order or a trapdoor variant.** For door 1, the interesting direction is whether *exponentiation inversion* (an e-th root in G_T with e = (p^k − 1)/r) becomes easy **with the trapdoor** (the factorization of M) yet stays hard without it. That is RSA-like root extraction inside G_T. **Next question (open):** does a trapdoor for exponentiation inversion give ψ only as an *inverse pairing value* (a preimage pair), or as a group isomorphism G_T → G? Note 19 needs the latter, and preimage pairs give only "a" with e(P, Q) = z, not a canonical ψ(z).

**Resolution of the question above.** *Fixed-argument* pairing inversion (FAPI) is the canonical ψ: fix Q₀ ∈ G, and given z ∈ G_T find P with e(P, Q₀) = z. On cyclic G with e(·, Q₀) non-degenerate this is a group isomorphism, so ψ_{Q₀}(z) = P is the Verheul map. Door 1 is exactly **FAPI at composite order N, with DL kept hard.**

**Why the factorization alone is no trapdoor.** CRT splits FAPI into FAPI in each prime-order component, where it is believed hard: GHV's evidence. So knowing p and q doesn't let even the keyholder invert, and *nobody* can build ψ for ordinary pairing-friendly curves. Door 1 needs a curve family where FAPI has a **separate trapdoor**: a secret that makes the final-exponentiation and Miller-loop inversion easy, which can be published as an evaluator without revealing p, q or DL. Known constructions of trapdoors of this kind go through iO (YYHK). **That is the precise remaining object.**
