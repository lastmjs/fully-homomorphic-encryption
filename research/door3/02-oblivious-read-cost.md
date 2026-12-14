# Measured-kernel cost of an oblivious read (door 3)

*Research log, 2026-12-14.*

An oblivious read of A[i], with A an encrypted array of n words and i encrypted, can be done as a dot product ⟨onehot(i), A⟩ with an encrypted one-hot index. With the tuned lazy BGV kernel (free-noise note 04: 17 ns per element, encrypted · encrypted, 1 core):

| n | Oblivious read (≈ 17 ns · n) | Native random read | Slowdown |
|---|---|---|---|
| 2^10 | ≈ 17 µs | ≈ 5–100 ns | ≈ 10²–10³ |
| 2^20 | ≈ 18 ms | ≈ 100 ns | ≈ 10⁵ |
| 2^30 | ≈ 18 s | ≈ 100 ns | ≈ 10⁸ |

Producing the one-hot vector from an encrypted index needs comparisons (≈ log n LUT bootstraps, or client-side generation when the index comes from the client).

**Conclusion.**
- Small arrays (≲ 2^10, e.g. lookup tables and small structs) are fine at ≈ 10²–10³.
- **Heap-sized random access is the dominant cost for general programs.** Door 3 needs sublinear oblivious access: DEPIR (≈ 21 ms amortized per query today, no better than the 2^20 scan) or the open secret-key permuted-code candidates.
- For the single-user model with an online client, **interactive ORAM** (Path ORAM, O(log n) blocks per access with client state) is a practical alternative, costing ≈ log n round trips' worth of bandwidth per access. That is the door-3 analog of client-aided refresh.

**Interactive ORAM, quantified (Path ORAM, n = 2^20, Z = 4, 64 B blocks):**
- ≈ 2·Z·log n ≈ 160 blocks ≈ 10 KB moved per access. At 1 Gbps that is ≈ 80 µs (≈ 800× native) plus **one round trip per dependent access** (1–50 ms), which gives ≈ 10⁴–10⁵× for pointer chasing.
- Independent accesses can be batched or pipelined, bringing throughput to ≈ 10³×.
- So **interactive ORAM is no better than the FHE scan at n = 2^20 for latency.** It wins only for larger n or batched access patterns.

Door 3 has no cheap answer today in any model. It is likely the hardest of the three doors for "any Node app", which leans on hash maps and objects.

**Linear-scan floor.** Any scan-based oblivious read touches the whole array, so it is memory-bandwidth bound: n·w bytes at ≈ 10 GB/s. For n = 2^20 eight-byte words, ≈ 0.8 ms (≈ 8·10³× native). SimplePIR-style LWE schemes run near this rate (≈ 10 GB/s, plaintext database plus client hint). The FHE scan here (≈ 2.8 GB/s over 48 B ciphertext words) is ≈ 20× above the floor because of ciphertext expansion. **Below the scan floor needs sublinear (DEPIR-type) access: door 3 proper.**
