# Noise-free FHE: landscape, barriers, and the core problem

*Research log, 2026-12-14. Track: FHE with no noise, or with noise that is nearly free to manage.*

Status of sources: everything marked **[read]** was read in the primary source. Everything marked **[secondary]** comes from news, trackers, or summaries and has not been checked against the paper. Lab results from 2026 are mostly self-published and not yet refereed.

---

## 1. What the 2026 AI math results tell us

### 1.1 The lesson about method

In 2026, frontier models produced or claimed a long run of results that were thought to be out of reach:
- **[secondary]** OpenAI's disproof of Erdős's unit-distance conjecture (May). Gowers, Alon and others checked it.
- **[secondary]** The Alpöge/Claude proof of GRH (Nov 20). Lean-certified by the Lean FRO and Mathlib reviewers.
- **[secondary]** Claims of VP ≠ VNP, a refutation of ETH, a strongly polynomial LP algorithm, Schanuel's conjecture, abc, and more.

Three patterns stand out:

1. **Swap in a richer algebraic object than the one everyone used.** Unit distance replaced the Gaussian integers with number fields that have infinite class field towers, using Golod–Shafarevich theory to show they exist. The "obvious" structure turned out to be a special case of a better one.
2. **Transplant a method from a neighboring field.** Alpöge's GRH proof descends from Stepanov's method for curves over finite fields. OpenAI's tensor-geometry framework (Strassen's asymptotic spectrum) was reused across complexity, matrix multiplication and transcendence.
3. **Counterexamples to "everyone believes it" statements**, found by explicit search: the unit-distance construction, the Jacobian conjecture in dimension 3 (Claude, disputed), the Köthe conjecture, the invariant subspace problem (Anthropic, claimed), and Borsuk in dimension 63.

For us this means: the barriers below are statements about the *structures people tried*. Each is a map of where the solution is not, and new structures can sit outside all of them.

### 1.2 Results that bear directly on FHE

| Result | Source | Why it matters here |
|---|---|---|
| **Quasi-polynomial quantum algorithms for integral and module lattices** (Anthropic, Nov/Dec 2026) | **[read]** working paper, anthropics/formal-math | Claims quantum time 2^{O(log² n)} for search Module-LWE of polylog rank over power-of-two cyclotomic rings, with short secret and error and polynomial-size moduli. Remark 12.12 says search **Ring-LWE in the BGV homomorphic-encryption regime (q ≫ n, bounded coefficients) falls in range** as n grows. The algorithm is galactic: it has no effect on concrete ML-KEM or FHE parameters today. But if correct, **structured-lattice FHE (BGV/BFV/CKKS, and TFHE's ring layer) has no asymptotic post-quantum security**. Unstructured LWE is not covered. Our track gets a second motive: lattice FHE's long-term foundation is now in question. |
| CVP NP-hard to approximate within n^{1/400} (OpenAI, Aug) | [secondary] | Strengthens the worst-case hardness of lattice problems in general. Says nothing about the structured case. |
| VP ≠ VNP over every field (Anthropic and OpenAI, Nov) | [secondary] | First unconditional algebraic lower bounds of this strength. Ostrovsky–Skeith-type results already prove "algebraic lower bounds for computing on encrypted data". A real arithmetic-circuit separation could become a *source of hardness* for algebraic noise-free schemes: security from circuit lower bounds rather than from lattices. |
| ETH false: subexponential exact #SAT for fixed-width CNF (OpenAI and Anthropic, Oct) | [secondary] | Weakens "exponential hardness" heuristics. Any new assumption should be checked against subexponential algorithms, not just exponential ones. |
| Matrix multiplication ω = 9/4 (OpenAI, Nov, claimed) | [secondary] | Makes linear-algebra attacks cheaper. That raises the bar for every algebraic scheme, since linear algebra is the historical breaker (§2). |
| Non-sofic groups exist: the unit group of the binary Leavitt path algebra (OpenAI, Aug) | [secondary] | Groups that resist approximation by finite permutation groups. Breaks of group-based noise-free schemes go through finding a permutation representation (§2, B4). Leavitt and Thompson-type groups have efficient normal forms, so they are candidate *ciphertext groups* (§4, D2). |
| Jacobian conjecture false in dimension 3 (Claude, Jul, disputed) | [secondary] | Polynomial maps with constant Jacobian that are not injective: new "almost invertible" polynomial structure, possibly useful as trapdoors. |
| Köthe conjecture false (Epoch/GPT-6 Astra, Sep) | [secondary] | New pathological ring structure (nil ideals), a possible source of rings that don't decompose nicely. |
| GRH proved (Alpöge/Claude, Nov) | [secondary] | Makes GRH-conditional algorithms (class groups, primality) unconditional. Neutral to slightly negative for number-theoretic hardness. |
| Unconditional factoring in L[1/3, O(1)]; discrete log in fixed characteristic below quasi-polynomial (Google Cogentic, Nov) | [secondary] | Theoretical. The existing landscape for RSA and small-characteristic pairings is unchanged. |

---

## 2. The barrier map: why every noise-free scheme so far has fallen

A noise-free FHE scheme consists of:
- a ciphertext space C with efficient operations ⊕ and ⊗ that keep ciphertexts **bounded in size**;
- a decryption map Dec: C → F₂ (or onto a small algebra) that is an **exact homomorphism** of those operations.

Writing Z = Dec⁻¹(0) for the encryptions of zero, security means: **given efficient access to (C, ⊕, ⊗) and many ciphertexts, the hidden homomorphism Dec, equivalently the hidden congruence Z, can't be learned.**

Every known failure is an efficient algorithm for learning a hidden homomorphism in some class of algebras.

| # | Barrier | Kills | Mechanism |
|---|---|---|---|
| **B1** | Linear decryption | Schemes where Dec is linear in the ciphertext coordinates (Domingo-Ferrer 2002/06; Kipnis–Hibshoosh MORE/PORE 2012; Xiao–Bastani–Yen 2012; Gupta–Sharma 2013; Li et al. 2016; Hariss–Noura–Samhat 2018) | Plaintext–ciphertext pairs (or, in the ciphertext-only case, linear dependencies among ciphertexts) give linear equations for the key. Wang (2016) argues linearly decryptable FHE is insecure even ciphertext-only. [secondary: GKS survey table, Wang abstract] |
| **B2** | Finite-dimensional algebras | Any scheme where C is a finite-dimensional algebra over a field, commutative or not, including octonion, matrix and quaternion schemes and GKS | Differences of encryptions of the same value span the kernel ideal, so it can be learned by linear algebra. Algebra decomposition (Wedderburn–Malcev, Rónyai-type algorithms) runs in polynomial time. The GKS analysis concedes that non-commutativity alone is no barrier. [read: GKS security analysis, 2026] |
| **B3** | Field homomorphisms | Deterministic encryption homomorphic over a prime field | Boneh–Lipton (1996): breakable in subexponential time via black-box field techniques. [memory; verify] |
| **B4** | Finite groups with a recoverable action | Group schemes in the Nuida (2014) and Ostrovsky–Skeith style; GRAFHEN (2025) for small n | Ciphertexts are words in a group L, and decryption is a quotient L → E ⊇ Enc(F₂) with hidden kernel Z. Todd–Coxeter coset enumeration on ⟨Z-ciphers⟩ recovers a permutation representation, after which membership is easy. GRAFHEN's own experiments: plain S_n broken for small n, semidirect S_n ⋊ S_n unbroken for n > 7. The key-class count (2^101) is not a hardness measure. [read: GRAFHEN, arXiv 2510.21483] |
| **B5** | Equality and comparison oracles | Schemes with a polynomial-time distinguisher for a fixed plaintext | Homomorphic comparison combined with such a distinguisher gives full plaintext recovery (comparison-based attacks, 2018). In GKS, the pairwise-rank test is a key-free equality test. [secondary] |
| **B6** | Size control by heuristic rewriting | GRAFHEN-style schemes | Multiplication doubles word length. Bounded size relies on rewriting rules that are only "pseudo-bounded", with no worst-case guarantee. Lengths may leak the plaintext. [read: GRAFHEN] |

**Algebraic impossibility results to respect** [memory; verify]: Ostrovsky–Skeith (2007), "Algebraic lower bounds for computing on encrypted data", rules out FHE whose homomorphism is with respect to abelian group structure of certain kinds. This pushes toward **non-solvable groups**, via Barrington's theorem (NC¹ = width-5 permutation branching programs over A₅). Gentry's ICM 2022 survey lists noise-free FHE as open, with non-solvable groups as the natural home.

### 2.1 What the barriers have in common

Every broken scheme published a structure in which **the hidden homomorphism is determined by polynomially many samples, and some general-purpose algorithm reconstructs it**:
- linear algebra, for vector spaces and algebras;
- algebra decomposition, for finite-dimensional algebras;
- coset enumeration, for finitely presented groups whose quotient has small index;
- black-box field algorithms, for fields.

A noise-free scheme has to make **"learn the hidden quotient" hard for every algorithm**, while **"compute in the ambient structure" stays fast** and sizes stay bounded.

---

## 3. The core problem, stated precisely

> **Hidden Quotient Problem (HQP).** Let 𝒢 be a family of groups with efficient multiplication and bounded-size normal forms. Fix the target group A₅, which is enough for all computation by Barrington's theorem. A key is a surjection φ: G → A₅ (or onto a group containing an encoding of F₂ as in Nuida's framework). Given G, polynomially many elements gᵢ together with φ(gᵢ) for those the attacker chooses to learn (known-plaintext), and a challenge g, compute φ(g).
>
> **Noise-free FHE from HQP:** ciphertexts are elements of G, homomorphic gates are fixed words (Nuida/Barrington encodings), decryption is φ. Exactness is automatic. Security is exactly the hardness of HQP for 𝒢, and **bounded normal forms give "noise-free" with ciphertext size independent of depth.**

The requirements on 𝒢 follow from the barriers:

1. **No efficient faithful small linear representation over any field, computable from samples.** Otherwise B1/B2: work with matrices and learn ker φ by linear algebra.
2. **No efficient recovery of permutation actions on cosets of ker φ.** Otherwise B4. The kernel has index 60 by construction, so coset enumeration over ker φ is the main threat. It must be defeated by the *presentation* of G (no usable finite presentation, or a presentation on which Todd–Coxeter blows up), not by the index.
3. **Normal forms of bounded size and fast multiplication.** Otherwise B6. Ideally automatic groups or something better.
4. **Random self-reducibility or re-randomization**, so that ciphertexts of the same message don't share structure. Otherwise B5.
5. **Plenty of A₅ quotients**, so the key space is large, while **finding** any one of them, or deciding whether a given map extends to one, is hard.

**Why this is not obviously impossible:** requirement 2 is a statement about finite quotients, and there are infinite finitely generated groups with solvable word problem in which deciding properties of finite quotients is undecidable or very hard (for instance, residual finiteness questions and the existence of quotients onto a given finite group). Existing schemes used **finite** groups (S₁₁) or groups whose finite quotients are easy to see. The structure of infinite groups with efficient normal forms (automatic groups; Thompson-type groups; Leavitt-algebra unit groups; branch groups such as Grigorchuk's; Golod–Shafarevich groups) is largely unused territory for this purpose.

---

## 4. Research directions

### D1. Make HQP hard via infinite groups with efficient normal forms (main construction track)
Candidate families:
- **Branch groups / automata groups** (Grigorchuk-type, Gupta–Sidki), which are residually finite with many finite 2-group quotients. A₅ is not a 2-group, so this needs a modification, such as automata groups over alphabets of size 5 or 6 that map onto A₅.
- **Golod–Shafarevich groups**, which have infinite pro-p towers. This is the same tool OpenAI's unit-distance proof used.
- **Linear groups over rings that are hard to linearize**: SL₂ over large finite rings has a small representation and so fails requirement 1. The aim is groups whose smallest faithful representation is superpolynomial.

For each candidate, the questions are: normal-form size, cost of multiplication, the number of A₅ quotients, and attacks (coset enumeration, linear representations, sampling the kernel and computing its generators).

### D2. Groups from Leavitt and Thompson algebras
The unit group of L₂ (now claimed non-sofic) contains Thompson's group V, and elements have compact tree-pair or Leavitt-word normal forms. V itself is simple, so it has no A₅ quotient. Candidate: products or extensions where the A₅ quotient is "buried", for example G = (V-like group) ≀ or ⋊ a part that carries the quotient. Question: can the quotient be planted so that recognizing it requires solving a hard problem about V?

### D3. Security from arithmetic-circuit lower bounds (if VP ≠ VNP holds)
Design schemes where learning Dec requires computing a VNP-hard polynomial (a permanent-like map) from VP-computable data. This would be the first noise-free scheme with a security argument rooted in proved lower bounds rather than heuristics. Needs a reading of the claimed VP ≠ VNP proofs to see whether they give average-case hardness. Worst-case separations don't directly give cryptography.

### D4. "Free noise": noise that never grows
In a different direction, keep lattices but change the noise dynamics:
- Encodings where homomorphic gates are **isometries on the noise** (noise maps to noise of the same distribution, as in exact rotations of discrete Gaussians), so noise stays constant instead of growing.
- Noise that is a **deterministic function of the ciphertext**, as in Learning With Rounding, with gates that commute with rounding.

The question is whether some gate set closed under these properties is universal. The Anthropic lattice paper's machinery (canonical filtrations, class states, Gaussian sampling on duals) is the most advanced toolkit on these structures and may be reusable.

### D5. Attack-first discipline (applies to every candidate)
For each construction, before believing it:
- linear-algebra attacks on all small representations;
- Todd–Coxeter / Knuth–Bendix with libsemigroups / GAP on the published presentation;
- statistical distinguishers on normal-form length and shape;
- known-plaintext key recovery.

Each candidate needs an attack log in this directory.

---

## 5. Immediate next steps

1. Get and read the primary sources this map depends on: Ostrovsky–Skeith 2007, Nuida 2014, Boneh–Lipton 1996, Gentry ICM 2022 §noise-free, and Wang 2016. Turn every [memory] tag into a citation.
2. Set up computational tools: GAP and libsemigroups for coset enumeration and finite-quotient search, plus a small Rust or Python harness for candidate groups.
3. Reproduce a B4 break on a small GRAFHEN instance. This calibrates the attack tooling.
4. Start D1: survey infinite groups with efficient normal forms and many A₅ quotients, and attack each on paper and in code.

## Sources

- GRAFHEN: Guillot, Hoang Duc, Koskas, Méhats, arXiv:2510.21483 **[read]**
- GKS security analysis: Graham, Marzougui, Pavlović, Shpilrain, arXiv:2610.37061 **[read, partly via summary]**
- Anthropic, "Galactic quasi-polynomial quantum algorithms for integral and module lattices", Nov 2026, github.com/anthropics/formal-math/lattices **[read: abstract, Thm 9.1, Remark 12.12]**
- OpenAI math index: github.com/openai/math (history.md); openai.com/index/model-disproves-discrete-geometry-conjecture; openai.com/index/ten-advances-in-mathematics **[secondary]**
- en.wikipedia.org/wiki/List_of_mathematical_discoveries_made_with_artificial_intelligence; github.com/bonninr/awesome-ai-solved-math **[secondary]**
- Google Cogentic papers: github.com/google-research/google-research/tree/master/cogentic_research_papers **[secondary]**
- Comparison-based attacks on noise-free FHE (2018), doi 10.1007/978-3-030-01950-1_11 **[secondary]**
