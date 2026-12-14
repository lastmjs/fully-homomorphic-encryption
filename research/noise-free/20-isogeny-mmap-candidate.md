# C20: isogeny-based "multilinear maps" (Boneh–Glass–Krashen–Lauter–Sharif–Silverberg–Tibouchi–Zhandry, 2018)

*Research log, 2026-12-14.*

## The construction (from memory of the published idea; not re-read)
- Work in an isogeny graph of ordinary curves over Z/NZ, N = pq.
- An encoding of a ∈ Cl(O) is the curve [a]·E₀. Its group-action structure lets anyone apply known ideals and combine encodings.
- The "multilinear" output is j([a₁ + ⋯ + a_n]E₀), or a similar invariant, computed from the encodings by the parties.
- Security needs a way to **sample curves in the isogeny class without learning their endomorphism ring**, which is an open problem (the paper's main assumption).

## Why it is dead for door 1 (noise-free ×)
1. **Only + on the exponents.** Encodings compose through the class-group action, so the combining operation is the group law of Cl(O), an abelian group. "Multilinear" here means n-party key agreement: a degree-n product in the exponent appears only as a *formal* combination of n *independent secrets*, the n-party Diffie–Hellman pattern. It is never a product of two *encoded* values that yields an *encoding* of their product.
2. **No closure.** The output is an invariant (j-value), not an element of the encoding space. There is no output encoding to feed into further operations. Degree is fixed at setup, like any graded / multilinear map.
3. It matches the funnel (note 05 §5): every known compact hidden-order algorithmic structure gives + only. C20 adds isogeny graphs over Z/N to that list *with* an explicit multilinear interface, and the interface still isn't a ring.

**Status: dead (structural; no attack needed).**

Lesson L8: "multilinear key agreement" ≠ "ring homomorphism on encodings". A door-1 object must have **closure**: the output of × lies in the same encoding space. Graded encodings without closure (GGH13, CLT13, isogeny mmaps) give bounded degree. Closure is exactly the self-bilinear requirement, consistent with note 19.
