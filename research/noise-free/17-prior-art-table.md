# Prior art: noise-free FHE proposals and the barrier that breaks each

*Research log, 2026-12-14. [lit] = break is in the literature; [here] = attack done in this repo; [barrier] = falls under a stated barrier, with no published attack found.*

| Proposal | Structure | Status | Barrier |
|---|---|---|---|
| Rivest–Adleman–Dertouzos privacy homomorphisms (1978) and Domingo-Ferrer (2002) | residues / polynomials mod N | broken [lit] | gcd / resultants (C10), known-plaintext linear algebra |
| Polly Cracker (Fellows–Koblitz) | polynomials, hidden ideal (point) | broken without noise [lit] (Albrecht et al. "Polly Cracker, revisited") | B2: Gröbner bases / linear algebra |
| MORE (Kipnis–Hibshoosh 2012) | matrices over Z_N, eigenvalue-type | broken [lit] | B1: linear decryption / eigenvectors (C7) |
| Li–Wang (ePrint 2015) | non-commutative rings, factoring-based | status unclear; Leonardi–Gusak 2023 adapt it | B1/B2 (det, gcd) if matrix-represented [barrier]; quantum-broken (Barcau–Pașol if commutative) |
| OctoM, JordanM (Wang–Malluhi 2016) | octonion / Jordan algebras over Z_N | broken [lit]: comparison attacks (Springer 2018), linear-decryptability attacks (ePrint 2020/264) | B1, B2 (Prop. 9: alternative algebras) |
| Nuida (2014–15) | presentations of N × G, commutator AND | no break found; framework only, open "non-artificial" construction | Prop. 2 (quantum), Prop. 6 (few keys), funnel (note 05) |
| Leonardi–Ruiz-Lopez (2019) | hidden homomorphisms G → H → K, XOR only | abelian instances broken [lit: arXiv 2302.12867]; **C₂^λ candidate broken [here, note 15]** | Thm 11 (subgroup membership via linear algebra) |
| Hriljac (2020) multilinear maps | hidden rational curve via tame automorphism | **broken [here, note 12]** | L7: univariate interpolation |
| GKS (arXiv 2610.37061) | idempotent ring, hidden ideal | KPA not claimed; analysis ongoing | B2 territory [barrier] |
| GRAFHEN (arXiv 2510.21483) | rewriting systems for S_n ⋊ S_n with secret generators | Todd–Coxeter breaks n ≤ 11 without semidirect, ≤ 7 with (Mitchell, App. B); n = 11 semidirect open | Prop. 2 (quantum: black-box S_n is easy once a faithful action is found), Prop. 6 / Thm 7 (few homomorphisms), funnel |
| CLTV (2015) + JLS iO | ElGamal + obfuscated gate | **secure under standard assumptions**; impractical | (none; classical only) |

**Pattern:** every proposal either
- (i) exposes linear or polynomial structure over a public ring (B1/B2/gcd/L7);
- (ii) reduces to subgroup membership in a group whose structure is computable (Thm 11, funnel); or
- (iii) rests on hiding a presentation of a small explicit group. That is classical-only at best (Prop. 2) and has few keys (Prop. 6), so security depends entirely on how hard it is to recover the presentation's structure.

The only proposal secure under standard assumptions is the obfuscation-based one. This matches the equivalence in notes 03, 05 and 11.

## Self-bilinear map literature check (2026-12-14)
- No construction of an **ideal** self-bilinear map (one without auxiliary input) was found up to 2026. Door 1 remains open.
- "Self-Bilinear Map from One Way Encoding System and iO" (Information 2024; ePrint 2015/747) instantiates the map with level-1 GGH13 encodings (with noise) plus **iO per element** (τ_a = iO(C_{α·a})).
  - Map outputs receive no fresh auxiliary input, so **repeated application is not supported**: it is not unbounded.
  - The authors state that their relaxed EDP assumption can't be reduced to standard problems, and zeroizing attacks are not analyzed.
  - **Not a door-1 object.** It is noisy, needs iO, and is single-use.

## GKS (Gribov–Kahrobaei–Shpilrain; security analysis arXiv 2610.37061, 2026)
- Private-key and noise-free. Ciphertexts are α(m) + j with j drawn from a secret ideal I of a public commutative ring, a direct sum of copies of Z_p in an idempotent basis.
- The 2026 analysis **claims only single-ciphertext IND-EAV (conditional on an open lemma) and explicitly does not claim KPA or CPA security.**
- It is a commutative ring-homomorphic scheme over a public ring, so it falls under barriers L5 (plaintext ring is a quotient of a public ring) and B2 (polynomial structure). **It isn't a candidate for this project's goal** (public-key, or at least CPA-secure, unbounded FHE), and no further work is planned on it.
