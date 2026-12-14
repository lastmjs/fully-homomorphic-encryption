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

### Quantifying oblivious memory (the hidden barrier)
- A data-dependent read from an encrypted array of n words, done by linear scan, costs ≈ n·c_slot ≈ n·(30–100) cycles, against ≈ 1–100 natively.
- For n = 10⁶ that is **≈ 10⁶× per access**, which would swamp everything else in pointer-heavy programs.

Known ways out:
- **Doubly-efficient PIR** (Lin–Mook–Wichs, STOC 2023, from RingLWE): server work polylog(n) per read after preprocessing. That covers reads of data the user encrypted (secret-key setting).
- **RAM-FHE** (Hamlin–Holmgren–Weiss–Wichs 2018–19): FHE for RAM programs with sublinear access per step in the single-key setting, combining ORAM-style structures with FHE.

**Concrete costs of DEPIR today are far from practical** (huge preprocessed databases). So, for the end goal, **efficient oblivious memory is a third research door ("door 3"), alongside noise (doors 1 and 2).** A Node app's heap is mostly random access, so near-native general programs need all three.

**DEPIR concrete state (2026):**
- The EUROCRYPT 2025 single-server construction needs ≈ 733 TB of server state at N = 2^23 (as reported by a 2026 follow-up).
- The follow-up reports 171 GB of state and **21 ms amortized per query** (batch of 5461, N = 2^23). Native: ≈ 100 ns, so **≈ 10⁵×**.
- Okada–Player–Pohmann–Weinert (FC 2024) optimized the LMW protocol.
- Lee (CRYPTO 2026): "Barely doubly-efficient SimplePIR" from plain LWE, with o(N/log N) server time.
- Chen–Ishai–Jain et al. (2026): candidate secret-key DEPIR with constant storage overhead. **This is the setting that matches the single-user goal.**

**Door 3 ladder today:** linear scan ≈ n·c_slot; DEPIR ≈ 10⁵× per read. Secret-key DEPIR with constant overhead is the most promising lead. *Follow-up: read the Chen–Ishai–Jain et al. construction and its assumptions (it is a "candidate", so it may be attackable — a natural target for this project's attack track).*

**Secret-key DEPIR lead: Chen–Ishai–Jain–Mour–Rosen–Xing (2026).**
- Built on the "permuted code" blueprint (Boyle–Ishai–Pass–Wootters; Canetti–Holmgren–Richelson 2017).
- Constant storage overhead (4.2× for a 37 GB database of 18-bit records) and **k^{o(1)} online server work**: under 600 KB read per query.
- If it is secure, oblivious reads cost ≈ 10³–10⁴× native, not 10⁶×.
- Its assumptions are **new and unstandard**: hidden permutations of Reed–Muller-type codewords. Earlier permuted-code PIR candidates have been attacked (e.g. Bordage–Lavauzelle-type analyses).
- **Attack-track target, door 3.** The secret-key setting also needs a full answer to *writes* (updates re-permute).

Also noted: "Doubly-Efficient PIR from Modular Forms" (arXiv 2611.11859), a new algebraic route; to read.

**Henzinger–Ragavan, "DEPIR from Modular Forms" (arXiv 2611.11859):**
- **Multi-server, information-theoretic** (s ≥ 2 non-colluding servers).
- Server work n^0.82 (s = 2), n^0.61 (s = 10); storage n + 1 bits per server. The tool is sparse "cone-delta" functions built from theta functions and the valence formula.
- **Not applicable to the single-cloud, single-server goal** unless one accepts non-colluding providers. Even then, writes appear to need recomputing the whole table (n·polylog n).
- Still, beautiful mathematics: modular forms giving sparse Fourier representations is a technique worth remembering for the noise-free track. A "degree-two in the exponent" trick is exactly what door 1 lacks for multiplication.
