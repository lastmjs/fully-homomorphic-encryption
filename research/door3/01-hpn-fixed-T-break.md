# The fixed-T HPN candidate (Canetti–Holmgren–Richelson 2017, §5) falls to a scalar-kernel attack

*Research log, 2026-12-14. Code: [attacks/hpn_scalar_kernel.py](attacks/hpn_scalar_kernel.py). Context: door 3 (oblivious memory). Secret-key DEPIR is the most promising route to sublinear oblivious reads, and CHR's candidate is the root of the permuted-code line.*

## The candidate
- The database is the Reed–Muller low-degree extension over F^m (|F|^m = poly(N)), stored under a secret permutation π of F^m (plus a value-hiding permutation τ).
- A query for z is k points. A degree-t curve γ with γ(0) = z gives y_s = π(γ(s)) for s ∈ T, and **y_s is uniform for s ∉ T. The noise set T is fixed for all queries** ("fixed-T" variant, the one with the search-to-decision reduction, Def. 6–7, Thm 4).
- Security rests on the **HPN assumption**: given polynomially many samples, no PPT algorithm recovers π or distinguishes the samples from uniform.

CHR's own linear attack (§4.3) puts vector-valued unknowns on every coordinate and asks that the whole query lie on a curve. The noise coordinates break it, which was the purpose of the noise.

## The attack (scalar kernel)
Unknowns: v_s(y) ∈ F for s ∈ [k] and y ∈ F^m, so k·|F|^m unknowns. Each query adds one linear equation:

  Σ_{s=1}^{k} v_s(y_s) = 0.

- **Uniform queries:** with Q ≳ k·|F|^m queries, the only solutions are v_s ≡ c_s with Σ c_s = 0 (dimension k − 1).
- **Real HPN queries:** additionally v_s(y) = λ_s · h(π⁻¹(y)) for every affine function h on F^m and every λ supported **on T only**, annihilating polynomials of degree ≤ t at the points of T. That needs |T| ≥ t + 2, and decoding already requires |T| > m(t−1)(|H|−1). Noise coordinates simply get λ_s = 0, so **the noise is invisible to the attack.**
- **Extra nullity** = (|T| − t − 1)·m.
- **Recovery:** the support of the extra kernel vectors is T. The kernel vectors give the map y ↦ π⁻¹(y) up to an invertible affine map of F^m. Low-degree curves are preserved by affine maps, so this is a functionally equivalent key. (CHR's RecoverPerm, §5.4, then also applies to the cleaned samples.)

## Experiments (exact rank over F_p)
| p | m | t | k | \|T\| (clean) | Noise coordinates | Queries | Nullity uniform | Nullity real | T recovered |
|---|---|---|---|---|---|---|---|---|---|
| 7 | 2 | 2 | 6 | 5 | 1 | 441 | 5, 5, 5 | 10, 9, 9 | **exact** |
| 11 | 2 | 2 | 10 | 4 | 6 (60%) | 1815 | 9, 9, 9 | 11, 11, 11 | **exact** |

## Cost and scope (honest)
- **Polynomial:** Q ≈ k·|F|^m queries and Gaussian elimination on a k·|F|^m-column system (sparse, k nonzeros per row). With |F|^m = N^{1+o(1)}: about N·k queries and Õ(N²·k²) time with Wiedemann. That **breaks the stated PPT hardness of decisional and search HPN (fixed T)**, though at practical N (2^30) the attack costs ≈ 2^60+. It also uses about N queries, the same order as a linear scan.
- **Does not apply** to CHR's "more conservative" variants (fresh random T per query, or secret evaluation points). There, λ would have to be supported in every query's clean set or depend on per-query points. Those are the variants later work builds on (BIPW17 random subsets; Chen–Ishai–Jain–Mour–Rosen–Xing 2026).
- **Novelty unverified.** Boyle–Holmgren–Ma–Weiss ("On the Security of Doubly Efficient PIR", 2021) studied these candidates, and I could not read it. This attack may be known.

## Takeaway for door 3
Fixed public structure across queries (fixed evaluation points, fixed noise positions) leaks through degree-1 kernels over the permuted domain, even with heavy noise. That is the same lesson as Theorem 11 and Blackwell–Wootters: **permutation hiding does not hide linear relations, because ranks are permutation-invariant.** Sound candidates must re-randomize the *structure* (points or subsets) per query. Next target: the random-subset variants. A rank attack needs relations that hold for *all* subset choices, e.g. pairwise "co-occurrence" statistics, which the t-wise independence of curves defeats for t ≥ 2.

## Random-T variant: why the attack stops, and what is left
With a fresh clean set per query (|T_α| = r out of k), fix any coordinate set S of size t + 2. The relation Σ_{s∈S} λ_s h(π⁻¹ y_s) = 0 holds only on queries with S ⊆ T_α, which is a fraction ρ ≈ (r/k)^{t+2}. The others are uniformly wrong.

So the attacker faces a **noisy linear system** over F_p with (t+2)·|F|^m unknowns and error rate 1 − ρ: equations either hold exactly or are random. That has the shape of LPN/LWE with *sparse* structured rows (t + 2 nonzeros, each a "one-hot" of a permuted point). Known tools for decoding sparse noisy systems are low-weight dual relations and the Arora–Ge linearization (needs low error rate). Whether constant-ρ instances are easy is the real question about the random-T candidates, and **it is the sparse-LPN regime**, which the 2026 Chen–Ishai–Jain et al. schemes presumably target.

**Next door-3 question:** are these sparse rows (one-hot over a permuted domain) easier than generic sparse LPN? Over F_p with p > 2, the constant-term structure (Σ_s λ_s = 0 relations from h = 1) gives free equations.

**Linearization for random T is too expensive.** Every real query has some (t+2)-subset S ⊆ T_α, so Π_{|S|=t+2} L_S(e_α) = 0 holds for all queries. That polynomial has degree C(k, t+2) in k·|F|^m unknowns, and Arora–Ge linearization needs (k|F|^m)^{C(k,t+2)} monomials. With k ≈ 2t and t ≈ log N/log log N, that is super-polynomial. **Random T survives this.** Any attack has to exploit the one-hot or permutation structure more cleverly.

## The current general conjecture resists the scalar-kernel attack by design
The current **permuted puzzles conjecture** (Conj. 3.3, as restated in Christ–Golowich–Gunn–Moitra–Wichs, arXiv 2512.08918):
- one global permutation π of [n] × F_q;
- each sample takes c ← C (any linear code with dual distance d = λ^{Ω(1)}) and m ≤ (1 − Ω(1))n random indices, and outputs (π(i_j, c_{i_j}))_j;
- the question is whether this is distinguishable from the same with uniform c.

The scalar-kernel analog sets v(π(i, a)) = w_i·a with w ∈ C^⊥. The relation Σ_j v(y_j) = 0 holds only when the sample's indices cover supp(w), which has size ≥ d. A random m-subset covers it with probability ≈ (m/n)^d, which is negligible. **Dual distance plus fresh random index subsets is exactly what kills this attack.** It is the same mechanism as random T in CHR. Fixed-T CHR failed because its "subset" was fixed.

Known breaks of earlier versions:
- the toy conjecture (rank attack, Blackwell–Wootters and BHMW);
- noise plus index permutation without an alphabet permutation (low-degree annihilating polynomials, their Thm 4.5);
- a footnote reporting that the "low-degree conjecture" is false for k > 1.

**Status of door 3:** the general permuted-puzzles conjecture is live. Attacking it would need nonlinear invariants surviving random subsets, a hard target. Parked as a long-horizon attack-track item.
