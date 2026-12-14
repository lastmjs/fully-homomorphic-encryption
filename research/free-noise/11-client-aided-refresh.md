# Client-aided refresh: unbounded depth when the key holder is online

*Research log, 2026-12-14. Measured with runtime/examples/refresh_demo.js.*

**Idea (known: interactive / client-aided FHE, outsourcing protocols).** In the single-user model the key holder is the only party who ever decrypts. If it is reachable during the computation, it can reset any ciphertext to a fresh degree-1 encryption: decrypt, then re-encrypt. The server never sees plaintext, and a fresh encryption carries no information about the old one.

**Runtime support.**
- `Client.refresh(enc)`.
- The tracer (`compile(fn, { maxDegree, refresh: true })`) inserts refresh points so no value exceeds the build's exact-decryption capacity.
- `runAsync(server, refreshFn, ...inputs)` calls `refreshFn` at those points. In a deployment, `refreshFn` is an HTTP round trip to the client.

**Measured (n = 2^16, default ℓ = 3 build, capacity degree 3, one core, refresh in-process):**

| Program | Refreshes | Server + refresh | Refresh cost |
|---|---|---|---|
| x¹⁶ + 3x (4 squarings) | 3 | 0.91 µs/element (exact) | 265 ns/element each |
| same, after client-path optimizations (below) | 3 | **0.53 µs/element** (exact) | **135 ns/element** each |

| Way to reset noise | Cost per slot | Needs |
|---|---|---|
| CKKS functional bootstrapping, CPU (measured, note 04) | 198 µs | eval keys, deep parameters |
| Relinearize + mod-switch every level (model, note 05) | ≈ 0.15 µs per level, but depth ≤ limbs | eval key (circular security) |
| **Client-aided refresh** | **0.135 µs CPU + 36 B/element of network** | the key holder online |

**Costs and limits.**
- **Network:** each refresh moves the degree-d ciphertext down (≈ 12·(d+1) B per element at ℓ = 3) and a seeded fresh one up (12 B per element). At 1 Gbit/s that's ≈ 0.3–0.5 µs per element per refresh, comparable to the CPU cost. On a WAN, latency adds one round trip per refresh *level* (independent refresh points batch into one round trip).
- **Security:** the client decrypts server-chosen ciphertexts. Its *responses* are fresh encryptions, which reveal nothing on their own. But if the server can ever observe a decryption failure, an abort, or anything derived from the plaintext, this becomes a decryption oracle, and the CCA reaction attacks (runtime README) apply. The client must refresh unconditionally and never signal failures.
- **Not a scheme-level advance:** it trades interaction for bootstrapping. It solves depth for an online single user, but not for an offline client or a multi-party setting. Door 2 (non-interactive cheap refresh) stays open.

**Effect on the goal (≤ 10× native).** Deep arithmetic now costs ≈ (server ops + refresh per level) ≈ 0.3–1 µs per element per level, against ≈ 1 ns natively: **≈ 300–900×**. One multiplicative level remains ≈ 3–9×. So the gap for deep programs is ≈ 30–90× above the target, dominated by decrypt + encrypt (NTTs). Levers:
- refresh only the values that are reused;
- a cheaper refresh encoding (the client sends back only c0 via seeds: done);
- vectorized NTT;
- batching independent refreshes into one round trip.

## Client-path optimizations (same day)
Profiling `encrypt_block` (ns per slot, ℓ = 3) went from 119 to 70:
- `lift_ntt` had a division per coefficient: 35 → 20.
- Error sampling was syscall-bound (`getrandom` per 64 KiB): 21 → 8. It now uses ChaCha20 keyed with 32 fresh kernel bytes, rekeyed every 2^16 words.
- Mask expansion ran scalar ChaCha with `%`: 26 → 10. It now runs 8 lanes in parallel, with a division-free reduction that is bit-identical to `%`, so the seeded format is unchanged. Tests check the RFC 8439 vector, the 8-lane output against the scalar keystream, and `rem_small` against `%`.

Decryption: Garner reconstruction used heap vectors and divisions per coefficient: 138 → 57 ns per element.

Net effect: refresh (decrypt + re-encrypt) went from 265 to **135 ns per element**.

## When refresh is worth it (honest accounting)
A refresh costs the client ≈ 135 ns per refreshed element. Native computation is ≈ 1 ns per element per op. So:
- **Refreshing data-sized vectors is self-defeating** if the client could simply hold the data. The client would spend more CPU refreshing than computing the answer itself. The x¹⁶ and (x·y)⁸ demos show the *mechanism*, not a sensible workload.
- **Refresh pays when the refreshed state is small relative to the server's data:**
  - model parameters or other iterative state (d values per round against n·d of data);
  - aggregates;
  - the client's query vector.

  The server does O(n·d) work; the client does O(d) work per round.
- It also pays when the client *can't* hold the data: it was uploaded once and deleted locally, or it's too large for the client. Even then, client work per refreshed element must be weighed against simply downloading the data.

**Design rule for the planner (future work):** prefer refresh points on low-dimensional values (after reductions, on broadcast parameters). Restructure programs so that large vectors stay at degree ≤ capacity: sufficient statistics, one multiplicative level over the data, and the rest on the client.
