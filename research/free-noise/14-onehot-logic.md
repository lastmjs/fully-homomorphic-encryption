# 14. Logic from client one-hot encodings: any binary function in one product (2026-12-14)

**Setting.** Single user. The key holder encodes its own inputs, so for small domains it can upload one-hot indicators oh_a[i] = [a = i] (i < k), one ciphertext array per i, instead of the raw value.

**Identities (exact over Z_t; one-hot means exactly one indicator is 1):**
- unary: f(a) = Σᵢ f(i)·oh_a[i]. This is a scalar combination with **no** ciphertext product.
- binary: f(a, b) = Σᵢ oh_a[i]·gᵢ, where gᵢ = Σⱼ f(i, j)·oh_b[j]. The gᵢ are k scalar combinations; the outer sum is one lazy-relin `dot` (k tensor products, **one** relinearization). Depth 1, whatever the table f.

**Noise.** The scalar combinations grow the noise by log2 Σ|f(i, ·)| bits. For small tables that fits without a switch (measured: k = 8, |f| ≤ 49, exact at L = 2).

**Measured** (leveled BGV, N = 2^14, one core; test `onehot_tests::onehot_binary_function`). Arbitrary table f on two 3-bit encrypted inputs:

| L | scalar combinations | lazy dot | per element |
|---|---|---|---|
| 2 | 1.7 ms | 1.9 ms | **220 ns** |
| 3 | 2.4 ms | 2.7 ms | 310 ns |

**Compared with the LUT route** (raw values in, interpolate f(a − b) and select): about 4 µs per element at L = 7, depth 6. One-hot is about **18× cheaper**, depth 1 instead of 6, and it handles *any* binary table, not just functions of a − b. Against a native table lookup (≈ 1 ns), logic moves from about 4·10³× to about **2·10²×**.

**Costs and limits:**
- **Upload.** k ciphertexts per value instead of 1 (8× for 3-bit values). Two 3-bit inputs as one-hot come to 16 ciphertexts per 16384 elements, about 1–2 MiB at L = 2.
- **Composition.** The output is a plain value, not one-hot. Producing a one-hot output needs m indicator tables ([f = v] for each v), so m dots, each with 0/1 coefficients (tiny noise). Each further binary stage costs one level.
- **Domain size.** Scalar work grows as k², products as k. Wider values decompose into digits (radix-k), with carries handled by table stages.
- **Security.** Nothing changes: one-hot vectors are ordinary BGV plaintexts. The server learns the domain size k, not the values.

**Next.**
- A compiler input type `onehot(lo, hi)`; unary `map` with no products; binary `fn2` as one dot; a one-hot output option.
- The same identities in the non-leveled runtime, where a degree-2 result goes to the key holder: tensors only, no relin. That should be cheaper still, on the order of 100 ns per element.

## Composition (one-hot outputs), and a 24-bit comparison
- **One-hot outputs:** `table(x, y, f, [lo, hi])` and `x.map(f, [lo, hi])` give one indicator per output value, built from 0/1 tables, so stages chain.
- **A bug found and fixed:** after a product, a ciphertext carries a message factor fac ≠ 1. Retargeting to factor 1 made the scalars k·fac⁻¹ about t/2 in size, and the noise overflowed at the bottom level.
  - The fix: all indicators of one computed one-hot value share the same factor, so `lin_comb` keeps that common factor and the scalars stay k.
  - As a safety net, a growth above 2^12 always switches.
- **24-bit comparison, measured** (eight 3-bit one-hot digits per operand, 16384 per block, one core):

| formulation | L | per block | per element |
|---|---|---|---|
| one-hot sign per digit, then merge tables `hi ≠ 0 ? hi : lo` (3-valued one-hot outputs) | 5 | 310 ms | 19 µs |
| sign and equality tables per digit, then the algebraic merge (s_hi + e_hi·s_lo, e_hi·e_lo) | 5 | 206–221 ms | **13 µs** |

  A native compare costs well under 1 ns, so this is about 10⁴×. Wide comparisons stay expensive. The cost is 16 depth-1 tables at the top level L = 5, plus a merge of depth 3. The levers are fewer levels at the top (the client could send digits at different levels) and larger digits (k = 16 gives 6 digits, but k² scalar work).
- **Lesson:** cheap logic means narrow logic. A one-hot 3-bit binary function costs about 250 ns; each further doubling of width adds a merge level and grows the top-level cost.
