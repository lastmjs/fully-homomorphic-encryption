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

## Measured (bgv31 with Garner decryption, any ℓ; uniform plaintexts over Z_t; 16,384 slots each)
| Limbs (logQ) | Highest degree that decrypts exactly |
|---|---|
| ℓ = 2 (62 bits) | 2 |
| ℓ = 3 (93) | 3 |
| ℓ = 4 (124) | 5 |
| ℓ = 5 (155) | **6** (degree 7 fails) |

So capacity ≈ ℓ + 1 for ℓ ≥ 4, better than the one-limb-per-degree model assumed.

**Chain timing with the *generic* `mul_any` kernel** (n = 2^20, single shot): each step costs 50–112 ns per element. x⁶ at ℓ = 5 ≈ 400 ns per element, **≈ 40× Node.** The model with fused kernels predicts ≈ 120 ns (12×).
- **The gap is kernel quality:** the generic kernel is ≈ 3× slower than the fused degree-1 kernel, and allocation-heavy. Fused per-degree kernels are the open engineering item.

**Garner decryption.** Mixed-radix reconstruction with u64 arithmetic replaced the u128 CRT. It supports any ℓ and is ≈ 30× faster: the test suite dropped from 6 s to 0.2 s.

## Prior art and novelty
- Decrypting higher-degree ciphertexts with powers of s is **textbook**. It goes back to Brakerski–Vaikuntanathan (2011), where relinearization was introduced precisely to *avoid* degree growth, and it appears in standard BGV/BFV expositions (e.g. Peikert's BFV notes; the noise-analysis literature treats the critical quantity as a polynomial in s).
- No novelty is claimed for the idea. What's new here is the **measured trade-off on CPU** for the single-user, results-to-key-holder setting:
  - capacity ≈ ℓ + 1 degrees at 31-bit limbs;
  - relin-free products are ≈ 5–13× cheaper than relinearizing at each step up to degree 10 (model);
  - degree ≤ 4–5 can stay within ≈ 10× of Node once kernels are fused.
