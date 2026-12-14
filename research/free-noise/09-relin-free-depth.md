# Relinearization-free depth: the near-native zone for low-degree programs

*Research log, 2026-12-14.*

**Setting:** single user, results returned to the key holder, who decrypts a degree-d ciphertext with s, s², …, s^d. The server never relinearizes or modulus-switches, and needs no evaluation keys.

**Measured anchors (bgv31):**
- Degree 3 decrypts exactly at ℓ = 3 (93 bits); degree 4 needs ℓ = 4.
- So ≈ one 31-bit limb per degree.
- Fused products: 0.2–0.6 ns per Montgomery product per limb per slot.

**Model** (0.5 ns per product-limb; digit key switching at ≈ 2.25 ns per NTT-limb per slot, from the measured 81 ns relin at ℓ = 3). The chain is x₁·x₂·…·x_D, all inputs fresh; Node at ≈ 2 ns per multiply:

| Degree D | Relin-free | Relinearize every step |
|---|---|---|
| 2 | 4 ns (2×) | 52 ns (26×) |
| 3 | 15 ns (3.8×) | 130 ns (32×) |
| 4 | 36 ns (6×) | 239 ns (40×) |
| 5 | 70 ns (8.8×) | 383 ns (48×) |
| 6 | 120 ns (12×) | 566 ns (57×) |
| 8 | 280 ns (20×) | 1071 ns (77×) |
| 10 | 540 ns (30×) | 1789 ns (99×) |

- Memory traffic grows as (d+1)·D·4 B per slot, which roughly doubles the relin-free costs at D ≥ 5 (est.).
- **The relin-free path is ≈ 5–13× cheaper than relinearizing at every depth here.** It stays ≲ 10× vs Node up to degree ≈ 4–5: variance, covariance, quadratic forms, low-degree polynomial features and small polynomial activations.
- Beyond degree ≈ 6, both grow, and refresh enters at ≈ 10 (CPU refresh measured at ≈ 200 µs per slot). Higher degree is door 2 territory.
- **Why relin-free wins:** a relinearization costs O(ℓ²) NTT-limbs per slot (≈ 10² products), while the extra tensor terms of a growing degree cost O(d·ℓ) products. Relin pays only when the degree would exceed the modulus or the ciphertext must be reused at degree 1 (server-side state, comparisons).
- **Next measurement:** degree 4–5 chains at ℓ = 4–5 in bgv31 (needs an ELL feature for 4/5 and fused per-degree kernels).
