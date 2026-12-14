# Door 1: a ceiling on security, and what a construction must look like

*Research log, 2026-12-14.*

## Proposition 14 (subexponential ceiling)
*Let G be cyclic of known squarefree order N with an efficient CDH oracle (a self-bilinear map). Then, given the oracle, discrete logs in G can be computed in time about L_p[1/2, √2] · poly(log N), where p is the smallest prime factor of N. The same bound holds for deciding the Route B′ plaintext bit.*

Sketch (Maurer's DL-from-CDH reduction, run without knowing p, ECM-style):
1. The CDH oracle makes the exponent ring Z_N a black-box ring: + is the group law, × is CDH.
2. Choose a random elliptic curve E: y² = x³ + ax + b over Z_N (a, b in the clear). Embed the hidden exponent x as the x-coordinate of a point. Computing the matching y requires a square root, which can be done with exponentiation in the black-box ring when #E(F_p) and the square-root exponent are compatible; a standard workaround is to randomize x until it is a square.
3. If #E(F_p) is B-smooth, the DL of that point in E(F_p) is computed by Pohlig–Hellman. All arithmetic stays inside the black-box ring, so p never has to be known: the smooth multiples are tried as in ECM.
4. A random curve has a B-smooth order with probability about 1/u^u (u = log p / log B). Optimizing B gives L_p[1/2, √2] trials, exactly as in ECM.

So door-1 security is at most **ECM-hard**. With N having ≥ 1536-bit prime factors, L_p[1/2, √2] ≈ 2^160 or more, which is fine classically. The ceiling also means **door 1 can't beat RSA-type parameters**, which matches the cost floor in note 14 (≈ 10³ per operation).

## What a door-1 construction must look like (consolidated constraints)
1. **Algorithmic, not algebraic** (Thm 13): group law and CDH computed by procedures with reductions or searches (like reduction of binary quadratic forms), not by fixed polynomial or rational formulas.
2. **Squarefree order with hidden factorization**, or hidden order (L6 rules out nilpotent tricks like Orlandi's).
3. **CDH easy without DL easy.** Since an efficient DL reveals the order (note 09), the CDH procedure must never output anything that pins down exponents.
4. **No public componentwise leak** (note 13): no gcd-type map, no element-order map.
5. **Classical only** (period finding breaks any such group quantumly).
6. **Parameters at RSA scale** (Prop. 14).

## Candidate families still worth checking against 1–6
- **(a) Class groups of real quadratic or higher-degree orders.** The infrastructure (distance function) of real quadratic orders is an algorithmic structure: "Shanks' infrastructure" has a group-like law with a real-valued distance. Is there any natural *bilinear* datum computable from reduced ideals?
- **(b) Groups from rewriting with hidden finite quotient structure** (presentation-based, as in Nuida and GRAFHEN). These are algorithmic by nature, but satisfy 1–6 only if subgroup membership is hard (see the critique in notes 01, 04 and the GRAFHEN literature).
- **(c) Hecke-algebra actions on spaces of modular forms mod N.** Hecke operators commute and act on a finite module. They are algorithmic (via Brandt matrices or modular symbols), but given explicitly as matrices they are linear, which would put them in B1/B2 territory.

## Checked (2026-12-14)
- **(a) Real quadratic infrastructure: dead for door 1.** The infrastructure of a real quadratic order is a "circle" ℝ/Rℤ, with R the regulator (hard to compute), carrying reduced principal ideals with distances. Giant steps (compose, then reduce) add distances, so it is group-like. But ℝ/Rℤ is a circle group with **no ring structure**: products of distances aren't defined modulo R. Adding the infrastructure to a hidden-order group still gives only +.
- **(c) Hecke actions: dead.** Explicit Hecke matrices are linear (B1/B2). Implicit actions through isogeny walks lead back to class-group-type structure (+ only).

## Packing under door 1 (link to free-noise note 01, P-pack)
Packing several plaintext slots into one door-1 ciphertext means CRT over several hidden prime factors rᵢ of the group order. ECM finds each rᵢ in time L_{rᵢ}[1/2], so **every slot prime must be about 1000 bits or more**, and the rate stays low. Door 1 can't be the packed, near-native object. P-pack needs something different.

## Checked: Weil representation / "degree two in the exponent" (from the DEPIR modular-forms paper)
- The Weil representation turns quadratic phases γ^{⟨x,x⟩} into *linear* operators on C[Z_q^d] (Fourier ρ_S, phase ρ_T).
- Used for door 1, the encoding of the exponent a would be a vector supported on a (e.g. e_a), and every available operation is linear on a q^d-dimensional space.
- Either q^d is small, so the encoding is explicit and falls to B1 (linear algebra), or the encoding is compressed. Compression needs a hidden basis, which leads back to the multivariate-gate barriers (note 07).
- **Dead for door 1.** The trick works in PIR because privacy there comes from information-theoretic masking across servers, not from computational hiding.
