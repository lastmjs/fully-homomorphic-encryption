# Client-aided refresh in the single-user model: costs and what it gives up

*Research log, 2026-12-14.*

The end-goal setting is **single user, with the client holding the key**. So a refresh can be done *by the key holder* instead of homomorphically:
1. The server adds a plaintext mask r (uniform per slot) to a low-level ciphertext, switches modulus down to ℓ = 1 (smallest size), and sends it.
2. The client decrypts m + r and re-encrypts freshly at the top level (or as a seeded symmetric ciphertext, half the size).
3. The server subtracts r.

The client learns m + r, i.e. nothing. The noise term reveals information about the computation only to the data owner, which is acceptable here. The server learns nothing new (IND-CPA).

## Cost model (N = 2^16, 32768 slots, 31-bit limbs)
- **Upload:** ℓ = 1, 2·N·4 B = 512 KB, which is **16 B per slot**.
- **Download:** a seeded fresh ciphertext at ℓ_top ≈ 4–6 limbs, ≈ 1–1.5 MB, ≈ 40 B per slot.
- **Client CPU:** decrypt and encrypt ≈ (1 + 2ℓ_top) NTTs ≈ 12 NTTs of 31-bit limbs ≈ 12·0.24 ms ≈ 3 ms per ciphertext, ≈ **0.1 µs per slot**.
- **Network:** at 1 Gbps, ≈ 1.6 MB ≈ 13 ms per ciphertext ≈ **0.4 µs per slot** (≈ 1.2·10³ cycles).

**Throughput:** a refresh costs ≈ 10³ cycles per slot against ≈ 1.5·10⁶ for a CKKS bootstrap (measured, note 04). That is **≈ 10³× cheaper**, which closes the refresh gap of note 05 for throughput-bound workloads.

**Latency:** each refresh round costs one round trip (≈ 1–50 ms). Programs with sequential multiplicative depth D need about D/L round trips. For L ≈ 4 and D ≈ 100, that is 25 RTTs ≈ 0.1–1 s. **This is latency-bound for deep sequential code.**

## What it gives up (honest)
- **The client must be online** during computation. That changes the product: "deploy to AWS and walk away" becomes "AWS plus an always-on key holder" (laptop, phone, or a hardware token).
- **Non-polynomial functions:** the client can also apply any function during refresh (the server sends the mask r with the ciphertext, the client computes f(m) and re-encrypts). Comparisons and branches then cost one round trip each. But this **slides toward the client doing the computation**, and for branchy code most of the work happens client-side, which defeats outsourcing.
- It is an established design point ("client-aided" or interactive FHE, as in some PPML systems), not a new primitive.

## Verdict for the ladder
In the single-user model with an online key holder and bandwidth ≥ 1 Gbps, packed FHE plus client-aided refresh puts **linear and algebraic workloads at ≈ 10–100× and arithmetic-circuit workloads at ≈ 10²–10³×**, limited by RTT for deep code. **The non-interactive "walk away" goal still needs doors 1 and 2.** This is a useful milestone design, not the end goal.
