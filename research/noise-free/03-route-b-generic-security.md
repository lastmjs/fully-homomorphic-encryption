# Route B: is the self-bilinear-map scheme secure if the map exists?

*Research log, 2026-12-14. Follows [02-structure-and-routes.md](02-structure-and-routes.md) §3.*

Route B scheme recap: G is cyclic of order n = 2m, with m odd and secret. Ciphertexts are gˣ. XOR is the group operation, AND is the self-bilinear map e(gᵃ, gᵇ) = g^{ab}, and decryption is x mod 2. The attacker therefore works in the **ring Z_n, available only "in the exponent"**:
- it can add, subtract and multiply encoded elements;
- it can test equality of encodings, since encodings are unique;
- it can encode any integer k as gᵏ.

## 1. Generic-ring analysis

Model: the attacker is a generic algorithm for the ring Z_n with n = 2m unknown. It gets handles to 1 and to a challenge x, where x is either uniform among even residues or uniform in Z_n. It may form handles of integer polynomials p(x) by ring operations, including repeated squaring, so degrees can be exponential. Its only information comes from equality tests p(x) =? 0 in Z_n.

By the Chinese remainder theorem, Z_n ≅ Z₂ × Z_m and x ↦ (x mod 2, x_m). The x_m component is uniform and independent of the bit in both cases. An equality test p(x) = 0 holds exactly when

  p(x) ≡ 0 (mod 2) **and** p(x_m) ≡ 0 (mod m).

**Claim.** The test leaks the parity of x with non-negligible advantage only if the attacker has produced a polynomial p that **vanishes on a non-negligible fraction of Z_q** for every prime q dividing m (or for one prime factor, if only partial information is wanted), while **not** vanishing identically mod 2.

**Sketch.** If p doesn't vanish on a noticeable fraction of Z_q for some prime q | m, then for a uniform x_m the test fails except with negligible probability, whatever the parity, so it leaks nothing. ∎

A polynomial of polynomial size (a straight-line program) vanishing on a noticeable fraction of Z_q falls into one of two cases:

1. **p has all coefficients ≡ 0 (mod q).** The attacker has built an integer multiple of q. Example: p(x) = c·x with q | c and c odd. Then p(x) = 0 exactly when x is even, which is a full break.
2. **p vanishes as a function on Z_q without being identically zero.** For a straight-line program of bounded degree d, Schwartz–Zippel caps the fraction of roots at d/q, which is negligible. For exponential degree, the only way to vanish on many points is through the multiplicative structure: x^K ≡ x on Z_q when (q − 1) | (K − 1). This requires a multiple of q − 1 (Pollard p − 1 style), or more generally a multiple of the order of some algebraic group over F_q.

**Conclusion (generic security).** In the generic ring model, deciding the parity of x requires producing an integer multiple of q, of q − 1, or of another group order attached to a prime q | m. That is **order finding for an unknown order**. The generic lower bounds of Damgård–Koprowski and Shoup put that at roughly √q generic operations.

Parameter conditions this gives:
- every prime q | m must be large (≥ 2^256 for 128-bit security);
- q − 1 must have a large prime factor (defeats p − 1);
- similarly for q + 1 and related orders (defeats Williams p + 1 and elliptic-curve-style methods). These are the same conditions as for RSA primes.

**Status:** sketch only. To make it rigorous: formalize "vanishes on a noticeable fraction", handle straight-line programs with exponentially many terms, and adapt Aggarwal–Maurer (EUROCRYPT 2009) to this setting.

**Meaning:** **Route B is generically sound.** In the generic ring model, an efficient self-bilinear map does not by itself leak the decryption key. All of Route B's difficulty sits in *constructing* the map in a real group without leaking more than a generic map would.

## 2. The construction tension

A public self-bilinear map is exactly a **public CDH oracle**: given gᵃ and gᵇ, it outputs g^{ab}. So we need a concrete group in which:

| Requirement | Why |
|---|---|
| CDH is **easy** (public, efficient) | it is the AND gate |
| The order is **hidden** | the order gives m, which is the key |
| Index-2 membership is **hard** | that is semantic security |

Known groups fail it:

| Group | Problem |
|---|---|
| Z_N^\* and its subgroups, N public | A DH oracle mod N factors N (Shmuely 1985; McCurley 1988; Biham–Boneh–Reingold 1999). |
| Class groups Cl(Δ) | CDH is believed **hard** there; it underlies class-group key exchange. Hidden order holds, but the AND gate is missing. |
| Elliptic curves over Z_N | Same issue as Z_N^\*. |
| Groups where CDH is easy, such as (Z_n, +) | The order is public. |

**Observation.** In ordinary groups, "CDH easy" and "order hidden" tend to exclude each other. By Maurer–Wolf, a CDH oracle often yields discrete logs, and discrete logs on gⁿ⁺¹ = g expose n. Route B therefore needs a group in which:
- (i) CDH is easy only *with respect to a single fixed generator* (that is all the scheme uses);
- (ii) Maurer–Wolf fails because the order is unknown and its factors are large (Maurer–Wolf needs auxiliary groups of smooth order over F_q, where q is a factor of the order).

Point (ii) holds automatically in the generic analysis of §1. So **nothing known rules Route B out.** What's missing is a candidate group in which (i) holds.

## 3. Where a CDH-easy, order-hidden group might come from

1. **Groups with a hidden ring structure in their exponent.** We want G ≅ (Z_n, +) where the isomorphism is hidden, the encoding is unique, and an exponent multiplication is publicly available. Equivalently: an **encoding of the ring Z_n** with public addition, multiplication and equality, whose characteristic is hidden.
   - This is a "graded encoding with a single level". Multilinear-map candidates (GGH13, CLT13) were noisy encodings and were broken.
   - A **noise-free encoding of a ring with hidden characteristic** is the core object. Route B has reduced to it exactly.
2. **Rings acting on groups.** If a ring S acts on an abelian group G by efficient endomorphisms (as O_K acts on CM elliptic curves through isogenies, or on class groups through Galois), and there's a hidden bijection between S/I and G, then multiplication by "the element of S represented by c" would be the bilinear map. The obstacle: going from c ∈ G to the endomorphism it represents is usually a hard problem (CSIDH-type). Unless the representation is designed so that c *carries* its endomorphism. That is the YYHK approach: auxiliary information, which grows.
3. **Non-growing auxiliary information.** YYHK's auxiliary input is an obfuscated circuit, and composing circuits grows them. If the auxiliary information were itself a *group element* (closed under composition), it would not grow. Concretely: pairs (gᵃ, φ_a), where φ_a is an efficiently evaluable map "multiply exponent by a", represented compactly in a ring of maps that is closed under composition and addition. **The ring of maps must itself be a compact encoding of Z_n**, which brings us back to item 1. This circularity looks fundamental: a self-bilinear map is equivalent to a compact unique encoding of Z_n with hidden n.

## 4. Reformulated target

> **Hidden-characteristic ring encoding (HCRE).** Find a family of rings Z_n, with n = 2m and m secret with large prime factors, and an encoding Enc: Z_n → {0,1}^s such that:
> - addition, multiplication and equality on encodings are efficient and public;
> - Enc(1) is public;
> - given the encodings, computing n (or any multiple of a prime factor of m, or of such a prime minus one) is infeasible.
>
> By §1, an HCRE that behaves generically gives **noise-free FHE**: ciphertext Enc(b + 2r), exact, compact, unbounded depth.

HCRE is a cousin of the "**ring with hidden characteristic**" or "**black-box ring with unknown order**", which is studied mainly as an attacker's model and never constructed as a primitive.

Most familiar ring encodings reveal the characteristic:
- residues mod n reveal n;
- matrix representations reveal it through gcd (Prop. 3 of note 02);
- polynomial quotient rings Z[x]/(f) have characteristic 0 or a public modulus.

**Candidate idea to explore next.** Rings presented as *quotients of a huge public ring by a hidden ideal, with canonical forms but no exposed characteristic*. Example: R = Z[x]/(f(x)) with the hidden ideal I = (n, g(x)), working with canonical forms modulo a **public Gröbner-type rewriting system** that never mentions n explicitly. That is the ring analogue of Nuida's presentation obfuscation. The danger is that the rewriting rules leak I (cf. GRAFHEN). The attack to check first: do the public rules, as polynomials, generate an ideal whose elimination ideal ∩ Z = (n) can be computed (Gröbner basis over Z)? If so, it's broken.

## 5. Next steps

1. Attack the candidate idea in §4 before building it: under what conditions does a public rewriting system for R/I reveal I ∩ Z? (Gröbner bases over Z are effective. Is the computation infeasible at size, or easy?)
2. Search the literature for "ring with hidden characteristic", "encoding of Z_n with unknown n", "algebraic group of unknown order with efficient multiplication", and "self-bilinear map without auxiliary input" for constructions or impossibility results.
3. In parallel (Route A): pin down the minimal gate functionality to obfuscate, and check whether known special-purpose obfuscators (compute-and-compare, conjunctions, re-encryption) can be composed into it.

---

## 6. Update: the §4 candidate is dead, and the target is a known open problem

### Proposition 5: linear additive encodings reveal the characteristic
*Suppose ring elements are encoded as vectors in Z^t with bounded entries (normal forms over a monomial basis), and addition is "add coordinatewise, then reduce with public rules that are Z-linear". Then the public rules span a relation lattice L ⊂ Z^t with Z^t / L ≅ (R, +). The Smith normal form of L gives the additive group, and with it the characteristic n, in polynomial time.*

Every "quotient of a public polynomial ring by a hidden ideal, with canonical forms" (§4) has a complete rewriting system, which is a Gröbner basis. A strong Gröbner basis over Z contains a constant generating I ∩ Z = (n). **So the §4 candidate is broken immediately.** HCRE needs the **additive group itself to be encoded non-linearly with hidden order**, as in class groups or RSA groups, where the group law is a nonlinear map on encodings.

### Altuğ–Chen (arXiv 1810.00022) [read, partly]
- They build a *trapdoor group with infeasible inversion* from class groups acting on isogeny graphs over Z/NZ.
- They state that "it is not clear how to efficiently perform the multiplicative operation 'in the exponent'".
- They describe **self-bilinear maps without auxiliary input as open even assuming iO** (citing YYHK18).
- Their encodings also grow under composition. Once more, growth plays the role of noise.

### Where Route B stands now
Route B (noise-free FHE from a self-bilinear map on an unknown-order group) is generically sound (§1). It needs an object, a group in which **CDH is easy for structural reasons other than an easy discrete log, while the order stays hidden**, that is:
- an open problem even given iO;
- closely related to the long-standing question of whether a group can have easy CDH but hard DL.

In every known group, easy CDH comes from easy DL, which needs a known, smooth order. That is the opposite of a hidden order.

This doesn't close Route B. It identifies it precisely: **Route B = an efficient self-bilinear map without auxiliary input on a hidden-order group with a hidden index-2 subgroup.** A breakthrough there would be a breakthrough in its own right.

## 7. Route B′: known composite order suffices (2026-12-14)
Instead of hidden order, use a cyclic G of **known** order N = q₁·q₂ with hidden factorization, BGN-style:
- the exponent x ∈ Z_N ≅ Z_{q₁} × Z_{q₂};
- **plaintext** = x mod q₂ ∈ {0, 1}; randomness = x mod q₁, uniform;
- **Dec(c):** compare c^{q₁} with 1 and with g^{q₁};
- **AND** = self-bilinear map e(gˣ, gʸ) = g^{xy}; **XOR** = x + y − 2xy (two maps and products); **NOT** = g · c⁻¹.

**Generic security.** As in §1, a generic ring attacker over Z_N (N known) must produce a polynomial vanishing on a noticeable part of Z_{q₂} but not of Z_{q₁}. For straight-line programs of polynomial size, that needs a multiple of q₂ that is not a multiple of q₁, i.e., a nontrivial factor of N (or a multiple of q₂ − 1, which the safe-prime choice prevents). Cf. Aggarwal–Maurer (EUROCRYPT 2009): generic ring algorithms over Z_N vs factoring.

**So Route B′ needs: a group of known composite order N with hard DL and an efficient self-bilinear map.** This is weaker than YYHK's unknown-order requirement. Cheon–Lee's objection (a self-bilinear map makes CDH easy) is harmless here, since we never need CDH to be hard.

**Natural attempts:**
- (a) composite-order pairing groups have e: G × G → G_T ≅ μ_N ⊂ F_{p^k}^*. The missing piece is an efficient isomorphism μ_N → G, i.e., pairing inversion or a DL-type map. Believed hard.
- (b) Orlandi-type square-zero extensions are ruled out by L6.
- (c) Open: structures of known composite order where multiplication of exponents is *native*. In additive Z_N it is native but DL is trivial. Can DL be made hard in a ring of known order through an encoding that keeps both + and × public? That is exactly a **"ring with hard DL and known characteristic N"**: a one-way encoding of the ring Z_N with public ring operations. Generic hardness then rests on factoring.

### 7.1 Notes on (c), a one-way encoding of Z_N with public + and ×
- **Iso is free, DL is the point.** Any ring of order N and characteristic N is Z_N, and k ↦ k·Enc(1) (double-and-add) computes the isomorphism forward. So the object is exactly **a cyclic additive group of order N with hard DL plus a native multiplication.**
- **"One native operation" principle.**
  - Elements as residues: + and × both native, DL trivial.
  - Elements as gˣ: + native, × = CDH.
  - Elements as Zech exponents a (x = gᵃ): × native (add exponents), but + needs the Zech log Z(k) = log_g(1 + gᵏ), which is DL.
  - Every natural encoding makes exactly one operation native. **Route B′ needs an encoding in which both are native and decoding is hard.**
- **Parameter bound from B3 (Boneh–Lipton; Maurer–Raub).** If such an encoding existed, a generic attacker could still recover x mod p by running Maurer's DL-from-CDH reduction with auxiliary elliptic curves over Z_N, hoping E(F_p) is smooth. That is ECM-like, cost about L_p[1/2, √2]. So the prime factors of N need p ≳ 2^1024 for ≈ 2^139 security (estimate: ln p ≈ 710, √(ln p · ln ln p) ≈ 68.3, so e^{96.6}). This is compatible with RSA-3072-type moduli.
- **Linear-algebra caveat.** Kernels over Z_N are computable without factoring (Howell form). So eigenvector or linear schemes over Z_N fail even when the plaintext ring is all of Z_N (C7 extended).

### 7.2 Literature on Route B′(c) [abstract-level, via search]
- **Altmann–Jager–Rupp (ePrint 2008/156; ASIACRYPT-era):** for a large class of finite commutative unitary rings, *black-box extraction* (recovering x from its black-box encoding) is as hard as factoring. They read this as possibly "an indicator that secure ring-homomorphic encryption schemes exist". **So Route B′(c) is not ruled out generically. It is the recognized open problem "construct secure ring-homomorphic encryption over Z_N".**
- **Aggarwal–Maurer (ePrint 2008/260; EUROCRYPT 2009):** generic ring algorithms for RSA over Z_N give factoring. This supports §7's generic analysis.
- **Maurer–Raub (ePrint 2007/089):** field-homomorphic one-way permutations don't exist for small-characteristic extension fields, because the representation problem is efficiently solvable there. **Consequence: the plaintext ring must not be (or contain) a small-characteristic extension field in black-box form.** Z_N with a large composite N is fine.
- **Barcau–Pașol:** any ring-homomorphic encryption with commutative ciphertext and plaintext rings is **not quantum-secure**. This agrees with Prop. 2 and the period-finding remark. Route B′ is classical-only by nature.

**Where Route B′ stands:** classical security, generic soundness (factoring-equivalent per Aggarwal–Maurer and Altmann–Jager–Rupp), and one missing construction: a concrete encoding of Z_N with public + and × and hard extraction. If it existed, it would give the first noise-free, compact, unbounded FHE secure under a factoring-type assumption.
