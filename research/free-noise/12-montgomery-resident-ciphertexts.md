# Design: Montgomery-resident ciphertexts (halve mul's modular products)

*Design note, 2026-12-14. Implemented the same day in a narrower form, the "lazy factor" (see the end).*

**Today:** `mul` computes 3 Montgomery products per coefficient per limb (Karatsuba), each giving x·y·R⁻¹. It then does 3 more products by R² to return to the standard representation: 6 in total. Against SIMD C, mul is 20× while add is 8×.

**Idea:** store every ciphertext coefficient as c̃ = c·R mod q (R = 2^32), where c is the standard value. Then:
- `mont(ã · b̃) = (a b) R` is already resident: **3 products, no correction**;
- linear ops (add, sum's accumulation, Shoup scalar multiply, multiplying by a *standard* plaintext) preserve the single R factor;
- decryption c̃₀ + c̃₁ s + … = (m + t e) R needs one final multiply by R⁻¹ per coefficient (client side, negligible).

**Every touchpoint must agree:**

| Place | Change |
|---|---|
| encrypt | c₀ = (te + m − a s)·R. The mask a is uniform, so it can be *declared* resident: ã = a, and the effective standard mask a·R⁻¹ is also uniform. Then c̃₀ = (te + m)·R − ã·s. |
| decrypt | multiply the NTT-domain sum by R⁻¹ before the inverse NTT |
| add_scalar / add_plain / partial_const | add c·R, not c |
| mul_plain / mul_scalar | unchanged (standard multiplier × resident value) |
| dot | Montgomery products of resident values give resident values; the finish becomes mont(z)·R (adjust the R-power constant) |
| mul_any | drop the r2 correction |
| sum | unchanged (linear) |
| serialization | coefficients stay < q; format version bump (BGV2/BGS2), because old files are standard form |
| shared-mask format | same treatment for b_i |

**Expected effect:** mul goes from 6 to 3 products, so ≈ 1.5–1.8× faster when compute-bound, which is ≈ 20× → ≈ 12× against C. Exactness is unaffected, since it's a bijective change of representation per limb.

**Test plan:** decrypt(encrypt(x)) for all features, every op against plain, cross-check against the current standard-form implementation via a conversion helper, and the AVX2 and scalar paths agreeing.

## What was implemented instead: a lazy Montgomery factor (2026-12-14)

Changing the representation globally touches every op and the wire formats. A narrower version gets the same mul saving:
- **The tag.** Each `EVec` carries `rk`: stored coefficients equal the true value × R^(−rk).
- **mul / mul_any** use plain Montgomery products, with no R² corrections, and set rk = rk_x + rk_y + 1.
- **Ops that keep the factor:** `sum`, `mul_scalar`, `mul_plain(_enc)`, and `add` of equal factors are all linear.
- **Normalizing:** every other op, `decrypt` and `to_bytes` call `normalized()` once (one Shoup multiply by R^rk mod q per coefficient). File formats don't change. Factors are capped (inputs are normalized before rk would reach 32).

**Before measuring the gain, check where the time goes.**
- In a fresh Rust process, allocating the output and first touching it cost **10 of 19 ns/elem** for mul: page faults on memory glibc had returned to the OS. With glibc told to retain memory, mul fell to 12.7 ns/elem.
- In Node the addon already reuses memory, so that cost doesn't appear there; the allocator settings made no difference.
- The kernel itself: 3.19 → 2.14 ns per coefficient-limb in cache (1.49×).

**Result:**

| ℓ = 3, n = 2^21 | mul | vs warmed JS |
|---|---|---|
| before | 28.9 ms | 6.6× |
| after | 23.1 ms | 5.1× |

All six build configurations pass, including a new test (`lazy_factor`) that runs every op on factored inputs: mixed factors, serialization, and degree 3/4.
