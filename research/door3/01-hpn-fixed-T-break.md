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
