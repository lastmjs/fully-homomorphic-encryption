# Sketch: an "FHE environment" for ordinary programs, built on today's measurements

*Research log, 2026-12-14. Goal: a Node app deployed to AWS runs encrypted. This sketch shows which parts are reachable and where the research gaps sit.*

## Layers
1. **Front end:** JS/TS program, traced to an SSA IR (static-shaped loops unrolled or bounded, as in existing FHE compilers).
2. **Data-parallel lowering (the SIMT lever, note 05):**
   - Loops over arrays become slot vectors.
   - Branches become oblivious select (both arms evaluated in parallel slots when independent).
   - Unbounded loops need a public iteration bound, which leaks only the bound.
3. **Type-directed scheme choice:**
   - Additive and linear dataflow stays in packed RLWE without consuming levels: **≈ 10–30× native (measured)**.
   - Products are lazily tensored and relinearized at fan-in points: **≈ 10²×**.
   - Comparisons, branches and non-polynomial ops go through functional bootstrapping (LUT via CKKS, AKP25): **≈ 10³–10⁴× per op**, amortized over slots.
4. **Level scheduler:** places refreshes to maximize operations per level (intensity I).
5. **Runtime:** a key-switching-key cache, NTT-friendly 31-bit RNS, multi-threaded across limbs and ciphertexts.

## Expected slowdown by program class (on this machine)
- Aggregation, linear models, sums and maps: **10–30×** (near-native: reachable now).
- Dense ML inference and linear algebra: **≈ 10²×**.
- General business logic (branchy, comparisons): **≈ 10³–10⁴×**. **Research gap:** cheap comparisons and refresh (doors 1 and 2).

## Single-user threat model notes
One key holder, so no multi-key machinery is needed. The server sees access patterns only at the granularity the compiler fixes, so memory access must be oblivious (whole-array selects), which costs O(n) per access. **Oblivious RAM inside FHE is another major slowdown source for general programs**, and the near-native claim must count it: random access to an encrypted array of size n costs ≈ n slot-ops, packed into n/S ciphertext ops.
