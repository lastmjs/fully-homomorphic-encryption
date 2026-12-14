# Door 2: what a packed refresh must cost for near-native

*Research log, 2026-12-14. Companion to noise-free note 14. Numbers marked (est.) are order-of-magnitude estimates to be replaced by measurements.*

## The accounting identity
For a packed scheme with S slots, L multiplicative levels between refreshes, and a workload doing about k ops per slot per level:

  slowdown ≈ [ c_op + c_refresh / (k·L) ] / c_native,

where:
- c_op is the amortized per-slot cost of one homomorphic op, about O(log N) word operations plus key-switching for multiplications;
- c_refresh is the amortized per-slot cost of one bootstrap;
- c_native is about 1 cycle.

**Near-native (≤ 10×) needs both c_op ≲ 10 cycles and c_refresh/(kL) ≲ 10 cycles.**

## Where today's packed schemes sit (est.)

| Quantity | Typical CPU figure (single core) | Per slot |
|---|---|---|
| CKKS/BGV ring dimension N = 2^16, S = 2^15 slots | — | — |
| Homomorphic add | ≈ 1 ms per ciphertext | ≈ 30 ns ≈ 100 cycles |
| Multiplication + relinearization | ≈ 10–50 ms | ≈ 0.3–1.5 µs ≈ 10³ cycles |
| Bootstrap (full slots) | ≈ 10–60 s | ≈ 0.3–2 ms per slot |
| Levels left after bootstrap | ≈ 10–20 | — |

**So:**
- c_op(mul) ≈ 10³ cycles: about 100× too slow for near-native.
- c_refresh/(kL) ≈ (10⁶ cycles) / (k·15) ≈ 10⁴–10⁵ cycles for k ≈ 1: about 1000× too slow.

**Packed FHE today ≈ 10³–10⁴ slowdown on data-parallel work, with the refresh dominating.**

## Targets for door 2
1. **Refresh (dominant):** cut amortized per-slot bootstrap cost by about 10³. Known levers:
   - sparse-secret encapsulation;
   - bootstrapping in a smaller ring (ring switching / "thin" bootstrapping);
   - fewer rotations (baby-step giant-step in CoeffToSlot);
   - smaller RNS limb counts;
   - more levels per bootstrap (raising L means modulus growth and a bigger N, a trade-off).
   - **The theoretical question: is there a refresh whose per-slot cost is O(polylog N) word operations with small constants, rather than O(N log N · limbs · rotations / S)?**
2. **Multiplication:** key-switching dominates c_op(mul). Hybrid key-switching and gadget choices trade memory for speed.
3. **Workload side:** k (independent ops per slot per level) is set by the compiler's ability to vectorize sequential code, which lies outside cryptography.

## Measurement plan
- Measure TFHE PBS on this CPU: the scalar baseline, building now through the capped wrapper.
- Then measure CKKS/BGV packed ops and bootstrap with an open library (OpenFHE or Lattigo), if they can be built within the memory cap, to replace the (est.) figures above.
