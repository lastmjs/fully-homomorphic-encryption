# Branch elimination by encoding (single-user model)

*Research log, 2026-12-14. Measured with runtime/examples/range_query.js.*

When the key holder knows **which predicates** will be asked, but not the data-dependent outcome, it can encrypt indicator columns instead of making the server compare. With thermometer codes th_c = [x > c] on a fixed grid:
- `COUNT(WHERE x > c)` = sum(th_c)
- `SUM(y WHERE x > c)` = dot(y, th_c)
- bucket and histogram queries are differences of these
- multi-attribute AND of predicates = elementwise product of indicators (one multiplicative level)

**Measured:** n = 2^18, 9 range queries. All exact. Server 39 ms total, ≈ 3× a plain branchy JS loop. The client encrypts grid + 1 columns.

| Cost | Plain FHE comparison | Encoding-side |
|---|---|---|
| Server per predicate | ≈ 60 ct×ct mults + refresh (≈ 10⁴× a native branch) | one dot (≈ 2.5–3×) |
| Upload | 1 column | 1 + |grid| columns |
| Flexibility | any threshold, any time | thresholds fixed at encryption time |

**Scope.** This works for analytics and query workloads with predictable predicate families: dashboards, histograms, cohort filters. It does **not** handle general data-dependent control flow, where a branch depends on a value computed on the server. That remains door 2: a comparison at refresh cost.

**Related known ideas:** precomputed indicator encodings are standard in private database / PIR designs and in "bucketized" encrypted search. No novelty is claimed here; the contribution is the measured cost inside this runtime.

## Query-time thresholds without refresh: one-hot digit encoding (design, 2026-12-14)
The client encrypts each value x = Σ xᵢ Bⁱ (D digits, base B) as D·B indicator columns hᵢ,ᵥ = [xᵢ = v]. For any public threshold c chosen at query time:
- [xᵢ = cᵢ] = h_{i,cᵢ} (degree 1)
- [xᵢ > cᵢ] = Σ_{v > cᵢ} h_{i,v} (degree 1, additions only)
- [x > c] = Σ_{i} [xᵢ > cᵢ] · Π_{j > i} [xⱼ = cⱼ]

The prefix products Eᵢ = Π_{j>i}[xⱼ = cⱼ] are shared across terms, so the predicate costs 2(D−1) relin-free products and has degree D. It decrypts exactly while D ≤ 6 at ℓ = 5 (measured capacity).

| Range | B, D | Upload (columns per value) | Products | Est. server cost (generic kernel) |
|---|---|---|---|---|
| 2^16 | 16, 4 | 64 | 6 | ≈ 0.4 µs per element (ℓ = 4) |
| 2^24 | 16, 6 | 96 | 10 | ≈ 0.8 µs per element (ℓ = 5) |

- Compared with the general FHE comparison (≈ 60 ct×ct multiplications plus refresh, ≈ 20 µs per element even with client-aided refresh), that is **≈ 25–50× cheaper**, and thresholds are free at query time. The price is the upload size (D·B columns per value; seeded upload halves it).
- `SUM(y WHERE x > c)` = dot(y, [x > c]) adds one more degree, so use D ≤ 5 for that form.
- **Limits:**
  - The threshold digits are visible to the server, because it selects columns by them. Hiding c would need the client to encrypt c's one-hot digits too, and the indicator sums become dot products of encrypted one-hots (still degree 1 per bracket via Σ_v h_{i,v}·[c_i < v]: one extra degree per bracket).
  - It doesn't cover values computed on the server: those aren't digit-encoded.
