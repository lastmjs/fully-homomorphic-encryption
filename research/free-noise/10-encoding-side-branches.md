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
