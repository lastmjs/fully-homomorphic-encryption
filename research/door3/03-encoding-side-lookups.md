# Table lookups with client-encoded indices (single-user model)

*Research log, 2026-12-14.*

If the index i of a lookup A[i] is **client data** (an encrypted input column, not a server-computed value), the key holder can encrypt it one-hot over a small domain, with columns h_v = [i = v] for v < B. Then:
- **Plaintext table** A (server-known): A[i] = Σ_v A[v] · h_v. That is B scalar multiply-adds per element, linear (degree 1), with no comparison and no refresh. At ≈ 1–2 ns per scalar op per element (bgv31 fused affine ≈ 8× Node per op), a byte-indexed table (B = 256) costs ≈ 0.3–0.5 µs per element, against ≈ 1 ns native. That is ≈ 300–500×, but exact and refresh-free.
- **Encrypted table** (a column of encrypted values, the same table per element): Σ_v enc(A[v]) · h_v is degree 2. Fine for results returned to the key holder.
- **Larger domains** via digits: f(x) for x = (x₁, x₀) in base B needs the joint one-hot (B² columns), or a multivariate polynomial representation of f. The cost grows with the domain, so this is only for small tables (S-box style, categorical maps, bucketed functions).

**What it does not solve:** indices computed on the server (pointer chasing, hash maps over server-derived keys). Those are door 3 proper, which needs sublinear oblivious access: DEPIR, or interactive ORAM with its round trips (note 02).
