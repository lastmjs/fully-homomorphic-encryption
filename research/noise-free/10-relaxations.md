# Relaxations that don't help (and one that might)

*Research log, 2026-12-14.*

## R1. Allow slowly growing ciphertexts (polylog in computation length)
Prop. 1 (compact ⇒ finite) needs a hard size bound. If ciphertexts may grow like O(log L) bits after L gates, infinite groups come back. Group elements whose canonical forms grow logarithmically in word length are exactly groups of **polynomial growth**. By Gromov's theorem those are **virtually nilpotent**.
- Barrington needs a non-solvable quotient, so G must be virtually nilpotent with a finite non-solvable top: Z^k ⋊ A₅, or nilpotent ⋊ A₅.
- **Dead by L1:** the finite-index nilpotent kernel N satisfies laws, and A₅ has known exponent 60. Example: in Z ≀ A₅, the element x^60 lies in Z⁵, and c·x^60·c⁻¹ = σ_c(x^60) reveals whether σ_c = 1.
- **Intermediate growth:**
  - the Grigorchuk-type groups are p-groups, whose finite quotients are nilpotent, so there's no A₅ quotient;
  - Nekrashevych's simple groups of intermediate growth have no finite quotients at all.
  - Encodings of automaton-group elements grow linearly unless canonically compressed.
- **No escape here.**

## R2. Single user / secret-key FHE (no public encryption)
The user's target is single-user, so the server never needs to encrypt. But labelled samples are free anyway:
- NAND(c, NAND(c, c)) = NAND(b, ¬b) = 1 for **any** ciphertext c, so the server makes encryptions of 1 and, by NOT, of 0;
- AND(c, NOT c) gives many *distinct* encryptions of 0 when gates are deterministic and inputs vary.

So Brakerski-type learning (note 07) and Theorem 11 apply unchanged. **Secret-key gives no structural relief** for strong noise-free schemes.

## R3. Bounded depth (leveled noise-free)
- Pairings (BGN, composite order) give noise-free 2-DNF: unbounded XOR, one AND.
- k-linear maps would give depth log k.
- For general programs (the user's target: arbitrary Node apps) depth is unbounded. Leveled noise-free schemes need a refresh between levels, and that refresh is the CPRG, which is bootstrapping.

## R4. (Might help) Correctness only on a sparse reachable set
Note 07 §7: the composition-form obstruction (Prop. 9) needs the homomorphism identity on **all** of F₂^n × F₂^n. If D(P(x, y)) = NAND(D(x), D(y)) is required only on a sparse set E closed under P, the polynomial-identity arguments (top-degree, Schafer–McCrimmon, Weil) no longer apply directly.
- Theorem 7 (≤ n keys) still applies to the algebra (E, P).
- Theorem 11 still applies if XOR is a group law on a group containing E.

**The design question this leaves:** a deterministic quadratic (or low-degree) map P and a sparse set E with P(E × E) ⊆ E. E must not be recognizable, or it would give a hidden-structure test. P should behave "randomly" off E, so polynomial identities fail globally.
- In lattice schemes the analogous E is "small noise", and it is **not** closed under P: that is the growth.
- So the target is **E closed under P exactly, while E stays hidden.**
- If E is an algebraic variety, the attacker learns its equations by linearization from samples (if low degree), and the problem reverts to a hidden-ideal scheme over the coordinate ring (B2). So E must be non-algebraic or of very high degree.

### R4 analysis: hidden embeddings fail by dimension counting
Take E = Im ψ for a secret low-degree embedding ψ: F₂^m → F₂^n, carrying an inner gate algebra (F₂^m, P_S, D_S). Then P must satisfy P(ψ(a), ψ(b)) = ψ(P_S(a, b)).

- **E small** (|E| poly): the attacker enumerates E by closure, and Theorem 7 plus brute force over congruences of an explicit small algebra breaks it.
- **E large and ψ quadratic:** given ψ and P_S, the condition on P is a **linear system** in P's ≈ n·2n² coefficients, with ≈ n·C(2m, ≤4) constraints. Solutions need roughly n ≳ m²/1.7.
  - In the same range, E has **quadratic equations**: n²/2 quadratic monomials in c versus about m⁴/24 quartic monomials in a. So relations exist once n ≳ m²/3.5.
  - Those equations are found by linearization from about n² samples. That reveals E's ideal, and the problem reverts to a hidden-ideal scheme, which is B2.
- **Cost:** the attack costs about (n²)^ω. It exceeds 2^128 only for n ≳ 2^23, i.e., 1 MB ciphertexts and about 2^71 bit-operations per gate.

**Verdict:** R4 with algebraic embeddings is dead for practical sizes. The solvability of P and the learnability of E's equations come from the same dimension count. **R4 needs non-algebraic E**, which brings us back to obfuscation.
