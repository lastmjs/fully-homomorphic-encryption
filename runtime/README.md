# Runtime: encrypted computation from Node.js

Two Node.js N-API addons. They have the same API shape, except that `fhe31` returns `sum` and `dot` results through `decryptTotal`.

| Addon | Backend | Build |
|---|---|---|
| `node-addon/fhe.node` | OpenFHE BGV (public-key; relin + rotations on the server) | `node-addon/build.sh` (needs the in-tree OpenFHE build) |
| `node-addon/fhe31.node` | **`bgv31/`**: own secret-key RNS-BGV, fused kernels | `node-addon/build31.sh` (Rust, offline) |

## bgv31 parameters
- N = 2^14, t = 65537 (16,384 SIMD slots), three 31-bit NTT primes (logQ ≈ 93).
- Ternary secret, centered-binomial errors (σ ≈ 3.24), uniform masks from the OS CSPRNG (`getrandom`).
- logQ = 93 is far below the HE-standard 128-bit bound for N = 2^14 (logQ ≤ 438). There is no key-switching key, so nothing else counts toward Q.
- **Model: single user.** The key holder encrypts and decrypts. The server runs `add`, `sum` and `dot` without the key.
- `sum` and `dot` return a ciphertext whose slots sum to the answer: degree 2 for `dot`, with no relinearization. The key holder finishes the job with `decryptTotal` (decrypt using s and s², then add the slots). This is exact and needs no evaluation keys at all.
- Tests: `cargo test --release --offline` in `bgv31/` (round trip, add, sum, dot over multiple blocks with a partial last block).

## Measured (one core, this machine; JS baselines are warmed for-loops, `demo31.js`, n = 2^20)
| Workload | vs Node | Note |
|---|---|---|
| encrypted sum | **1.5×** (was 6.4× before the 2026-12-14 kernel fixes) | result finished by key holder |
| encrypted · encrypted dot product | **2.7×** (was 5.5×) | degree-2 result, no relin |
| encrypted + encrypted (elementwise) | **9.0×** | memory-bandwidth bound |
| encrypted × encrypted (elementwise) | **13×** | degree-2 output |
| a·x + b, scalar a, b (fused) | **13×** | memory-bandwidth bound |
| a·x + b, scalars as two ops | 23× | two passes, two allocations |
| a·x + b, plaintext arrays a, b | 42× | re-encodes the plaintexts each call |

**Two limbs (`BGV_FEATURES=ell2 ./build31.sh`, logQ ≈ 62), n = 2^22, end-to-end from JS, all verified correct:**
| Workload | vs warmed Node loop |
|---|---|
| encrypted sum | **1.0×** (was 3.8×) |
| encrypted · encrypted dot product | **1.9×** (was 2.5×) |
| encrypted + encrypted | **3.0×** (was 5.7×) |
| encrypted × encrypted (elementwise) | **3.4×** (was 8.8×; 5.3× before the lazy Montgomery factor and packed kernel) |
| 3·x + 7 (fused) | **5.7×** (was 8.4×) |
| 3·x + 7 (two scalar ops) | 7.8× |
| a·x + b with plaintext arrays | 21× (re-encoded every call); **6.2× pre-encoded** (`encodePlain`) |

**Lazy Montgomery factor (note 12):** products keep their R⁻¹ factor as a per-vector tag instead of paying three correction multiplies. Linear ops keep it; decryption and serialization remove it. mul at ℓ = 3, n = 2^21: 28.9 → 23.1 ms (6.6× → 5.1× vs JS). Then a packed 8×u32 AVX2 kernel (reductions via `min_epu32`, even/odd split only for the multiplies; 1.40× in cache) and outputs written straight into uninitialized capacity (no zero-fill pass): ℓ = 2, n = 2^22 mul 35.7 → 30.9 ms. Scalar multiply and fused affine use a packed AVX2 Shoup kernel (`affine_row`: hi32 via even/odd `mul_epu32`, the rest wrapping 32-bit): 3x + 7 at ℓ = 2, n = 2^22 18.8 → ≈10 ms.

All results are verified equal to plain JS (mod t). Tests: `cargo test --release --offline` in `bgv31/`.

**Against optimized native code, not just JS** (C, `gcc -O3 -march=native`, auto-vectorized, n = 2^22, same machine; `research/free-noise/native_baseline.c`). Warmed JS loops are scalar (≈ 1.1–2 ns per element), while SIMD C is memory-bound, so the honest native ratios are higher:

| Op (ℓ = 2) | Encrypted | C -O3 AVX2 | vs C | vs warmed JS |
|---|---|---|---|---|
| sum | 4.4 ms (was 4.9) | 0.89 ms | **4.9×** | 0.9× |
| enc·enc dot | 12.3 ms | 1.59 ms | **7.7×** | 1.9× |
| add | 12.2 ms (was 18.3) | 2.28 ms | **5.4×** (was 8.0×) | 2.0× |
| mul | 15.2 ms (was 46.2) | 2.27 ms | **6.7×** (was 20×) | 1.7× |
| 3x + 7 (fused) | 8.5–9.8 ms (was 18.5–29) | 1.37 ms | **6.2–7.2×** (was 14–21×) | 1.6–1.9× |

**Every basic operation is now under 10× optimized native C (2026-12-14).**

What got it there, in order of effect:
1. **Pool allocator** (`bgv31/src/pool.rs`). Profiling showed that large ops spent most of their time in page faults. JS frees results late (at GC), so every op wrote to fresh pages, and glibc returned freed memory to the OS. The pool:
   - serves buffers of 32 KiB and up from 2 MiB-aligned chunks with transparent huge pages;
   - keeps freed blocks on per-size free lists.

   Gains: mul 30.9 → 15.2 ms, add 18.3 → 12.2 ms. Cost: memory stays at its peak (demo peak RSS 763 → 875 MB). Set `FHE_POOL=0` to disable it.
2. **Lazy Montgomery factor** for products (note 12).
3. **Packed 8×u32 AVX2 kernels** for mul and for scale/affine.
4. **Outputs written without a zero-fill pass.**

The floor against C is the ciphertext expansion: 16 B per element at ℓ = 2 (24 B for degree-2 outputs) against 4 B. So streaming ops can't beat ≈ 4–6× of memory-bound C. sum, dot and add are within 2× of that floor. mul is still compute-heavy: 6 Montgomery products per coefficient per limb.

**Why elementwise ops sit at ≈ 9–13×.** A ciphertext slot occupies 2 parts × 3 limbs × 4 B = 24 B, against 4 B for an Int32. `add` moves ≈ 144 B per element (two inputs, one output) in 12.9 ms at 2^20, which is ≈ 11.6 GB/s: memory bandwidth. **For streaming elementwise ops the floor is the ciphertext expansion, 2·logQ / log t ≈ 11.6× here,** not the arithmetic.
- Levers: fewer limbs for linear-only data (ℓ = 2: ≈ 1.5×); larger t per slot to pack more bits; fusing operations so intermediates stay in cache (a compiler pass); writing in place.
- Reductions (sum, dot) only read, so they come out lower.
- **Kernel fixes (2026-12-14):**
  - sum: part/limb-outer loop order so the accumulator stays in L2, and a division-free Montgomery finish. It now streams at ≈ 12 GB/s, near memory bandwidth.
  - dot: an AVX2 Montgomery inner loop (bit-identical to scalar, tested) and a division-free finish, which was ≈ half the time at 2^18.
  - mul: an AVX2 Karatsuba tensor (bit-identical, tested).
  - **Memory:** ciphertext externals report their size to V8 (`napi_adjust_external_memory`) and use *basic* finalizers that Node runs synchronously during GC (`NAPI_EXPERIMENTAL`).
    - Before, a synchronous loop of ops never freed native memory: 200 discarded 72 MB results exceeded 6 GB. Now peak RSS is 239 MB.
    - Freed blocks are also reused instead of faulting in fresh pages, which is most of the add/mul speedup.

**Scope (honest).**
- Linear aggregation and one multiplicative level, with results returned to the key holder.
- Client-side encryption costs ≈ 125 ns per element and isn't counted in the ratios.
- Feeding a dot-product result into further server computation would need relinearization and rotations (≈ 20 ms fixed per result, estimated).
- Deeper multiplication, comparisons and memory access are not covered (see `research/ROADMAP.md`).

## Relinearization-free products (results to the key holder)
- `mul_any` multiplies ciphertexts of any degree without relinearization (degree adds). The key holder decrypts with s, s², s³, …
- **Measured noise limit at ℓ = 3 (logQ ≈ 93), uniform plaintexts:** degree 3 (x·y·z) decrypts exactly in 16,384 of 16,384 slots. Degree 4 fails in every slot (it needs ℓ = 4).
- Cost at n = 2^20 (single shot, one core): fused degree-1 × degree-1 ≈ 15–26 ns per element; generic `mul_any` degree-1 × degree-1 ≈ 41 ns; degree-2 × degree-1 ≈ 53 ns. So x·y·z costs ≈ 68 ns per element, against ≈ 120 ns for the relinearize-every-step path (est.) and ≈ 2 ns for plain JS (≈ 34×).
- The generic kernel is ≈ 3× slower than the fused degree-1 kernel. A fused kernel per degree pair is the next optimization.

## Example app: encrypted analytics (`examples/analytics.js`)
Mean, variance, covariance, correlation and a least-squares line over two encrypted columns.
- The server runs 5 encrypted reductions (2 sums, 3 dots) with no key.
- The key holder decrypts 5 totals and finishes in plain JS.
- All 8 statistics match plain JS exactly (n = 1024).

**Larger plaintext space (`--features tbig`: t = 1073643521, 30 bits, totals up to ±2^29).**
- Linear ops are exact at ℓ = 2. Depth-1 products (dot, mul) need ℓ = 3. Relin-free degree 3 needs ℓ = 4, and degree 4 needs ℓ = 5: about one limb more than with t = 2^16.
- Analytics on **n = 2^20 encrypted rows** (`BGV_FEATURES=tbig ./build31.sh`, then `FHE_T=1073643521 XMAX=20 node examples/analytics.js 20`): all 8 statistics match plain JS exactly. The server takes 38 ms for 5 encrypted reductions; plain JS takes 6.5 ms for one cold pass computing all five.
- Totals beyond 2^29 need CRT over 2+ plaintext moduli (not yet implemented).

**CRT for ≈ 2^60 totals (`node-addon/crt.js`).** Two builds, `BGV_FEATURES=tbig OUT=fhe31_t1.node` and `BGV_FEATURES=tbig2 OUT=fhe31_t2.node`, each with a 30-bit prime t (linked `-Bsymbolic`, so their identical symbols stay separate). Every op runs on both, and totals recombine exactly as BigInt.
- `examples/analytics_crt.js`: on **n = 2^20 encrypted rows with values up to 1000**, all five totals match plain JS bit-for-bit, up to 3.1·10¹².
- Server time: 74.5 ms for 5 reductions × 2 channels.

## Client / server over HTTP (`examples/client_server.js`)
- **Ciphertexts serialize** to a validated binary format (`serialize` / `deserialize`; magic, parameters, coefficient < q checks). Malformed bytes (wrong parameters, truncation, coefficients ≥ q) are rejected. **This is not integrity protection.** FHE ciphertexts are malleable by design, and an in-range modification decrypts to a different value undetected. Use TLS plus a MAC or signature over uploads, and verifiable computation if the server itself is untrusted for correctness.
- In one script, an HTTP server on 127.0.0.1 receives ciphertext bytes, runs encrypted `dot` / `sum` with no key, and returns ciphertext bytes. The client decrypts.
- Result: n = 2^16, 3.1 MB upload, both results match plain JS; an out-of-range coefficient is rejected.
- **Seeded uploads (`serializeSeeded` / `deserializeSeeded`):** the mask c₁ of a fresh ciphertext is expanded from a 32-byte seed by ChaCha20 (RFC 8439 test vector checked), so only seed + c₀ travel. At n = 2^16 the upload drops from 3.15 MB to 1.57 MB (≈ 12 B per element at ℓ = 3), and results are unchanged. The server regenerates c₁. Only fresh encryptions have a seed; results go back in full form. This is the same technique Kyber and SEAL use.
- **Deploying:** `deploy/Dockerfile` builds a container image of the keyless server (Amazon Linux 2023, Node 24, AVX2), tested end to end locally. `deploy/README.md` covers the variables, TLS and the threat model. Nothing has been created on AWS: that needs your account and your go-ahead.

## JavaScript API (`node-addon/index.js`)
`Client` (has the key: `encrypt`, `decrypt`) and `Server` (keyless: `add`, `mul`, `scale`, `shift`, `affine`, `mulPlain`, `addPlain`, `sum`, `dot`). Values are `EncryptedArray` and `EncryptedScalar`, with `toBytes()` and `EncryptedArray.fromBytes(buf, seeded)`. See `examples/api_demo.js`: a weighted score over encrypted features plus an encrypted dot, matching plain JS.

## Tracing compiler (`node-addon/trace.js`)
`compile(fn, opts)` traces a JS function over symbolic encrypted vectors (method chaining: `add`, `mul`, `scale`, `shift`, `affine`, `sum`, `dot`).
- **It tracks each value's degree *and* a log2 bound on its noise.** Large scalars, products with full-range plaintext vectors and big sums all count, not just ciphertext products. Plans that would not decrypt exactly are rejected. With `{ refresh: true }`, the planner inserts refresh points instead.
  - Noise model: fresh log2 t + 8 bits; enc×enc adds; enc×plain adds log2 t + 7; scale adds log2|k|; sums add log2(blocks).
  - Budget: 31·ℓ − 4 bits.
  - The model was calibrated to measured capacities: degree 3 at ℓ = 3, 5 at ℓ = 4, 6 at ℓ = 5.
- The parameters come from the addon build (`params()`); override them with `{ params: { t, ell } }`.
- It then runs the plan on the keyless `Server`, using fused kernels for degree-1 products and freeing each intermediate after its last use.
- `tests/noise_planner.js`: x·w⁴ (plain w), six scalings by 30001, and x³·30000² are each rejected without refresh and exact with one. Before this fix, all three passed the degree-only check and decrypted to garbage.

**CRT for products (verified 2026-12-14):** `crt.dot` over 2^16 encrypted elements with 20-bit inputs gives an exact result of magnitude ≈ 2^47, matching BigInt plain. Each 30-bit prime alone would wrap.

## Security review (2026-12-14) and fixes
An independent static review of `bgv31` and `fhe31.cc` found these problems; all are fixed, with regression tests (`review_fixes` in Rust, plus JS checks):
1. **Constants leaked into padding slots.** `addScalar` / `affine` / long `addPlain` put values into the unused slots of the last block, so `sum` / `decryptTotal` were wrong (e.g. Σ(x+1) over 3 elements gave 16390, not 9). Fixed: constants are masked to the valid slots, and plaintext operands are truncated to the vector length.
2. **Shared RNG across worker threads** could reuse masks or errors, which leaks plaintext differences. Fixed: one context per thread.
3. **`dot` silently dropped parts of degree ≥ 2 inputs.** It now rejects them. The tracer routes higher degrees to `mulAny` + `sum`.
4. **Malicious or oversized part counts could panic** (aborting Node). Fixed: parts are capped at 13 (the decryptable maximum) at parse time and in `mulAny`, and every C entry point catches panics and checks for null.
5. **Scalars weren't reduced mod T** (extra noise, and wrong results at ℓ = 2 for huge scalars). Fixed.
6. **Large allocations happened before the size check** in deserialization. Fixed: the exact or minimum size is checked first.
7. **FFI details:** null data for empty arrays, unchecked N-API statuses, and foreign externals accepted. Fixed: null-safe slices, checked statuses, and type-tagged externals.

**Still open by design (understand before deploying):**
- **No CCA security.** If a malicious server can observe *anything* about what the key holder does with decrypted results, adaptive "reaction" attacks can recover the key in about N queries. This is inherent to FHE schemes. Keys are per-process (`init` generates a fresh key), so rotate keys and never expose decryption outcomes or errors to the server.
- **No circuit privacy** (server-side plaintexts can leak to the key holder). That's fine in the single-user model.
- Ciphertexts and keys carry a random 64-bit **key id** (formats BGV2, BGS2, BGK2). Mixing ciphertexts under different keys, or decrypting under the wrong key, is refused instead of producing garbage. The id is random, so it reveals nothing about the key.
- Secrets are wiped when a context is dropped (key replaced, or worker or process exit).

**Second review (2026-12-14), all fixed, with tests in `tests/`:**
- the planner ignored noise (above);
- intermediates were kept for the whole run;
- a duplicated or malformed `/continue` could hang or reach a stale response (sessions are now taken atomically: 410 on reuse, refreshed values must match the shape that was sent);
- `DATA_DIR` defaulted to shared `/tmp` (now a 0700 directory under the server user's home, ownership-checked, with random `wx` temp files);
- stored columns could fill plaintext input slots;
- `Server.*Plain` accepted ciphertexts as plaintext;
- `deep_client` would refresh as often as the server asked (now bounded by its own plan);
- the plan DFS was recursive (now iterative);
- error messages could contain paths;
- there were no session, plan-size or disk caps (`MAX_SESSIONS`, `MAX_NODES`, `MAX_STORE`, plus `DELETE /col/<name>`).

## Deep programs over HTTP (`examples/server.js` `/run` + `/continue`, `examples/deep_client.js`)
- The client writes an ordinary JS function over encrypted values. `trace.js` compiles it to a **plan**: JSON with only op names, operand indices and integer constants, no code.
- The server validates the plan (`fromJSON`: whitelist, backward references, size limits) and re-plans it with its own parameters (noise and degree). It then runs the plan, pausing at each refresh point: it sends that ciphertext to the client and waits for a fresh encryption on `/continue/<128-bit id>`, with a timeout.
- **Measured on loopback** (default build, capacity degree 3), (x·y)⁸ + 2x + 1, so degree 17:
  - exact;
  - 3 refresh round trips;
  - 2.9 µs per element end to end at n = 2^16, counting input upload, HTTP and refreshes;
  - refresh traffic 36 B per element down (degree 2) and 12 B per element up (seeded).
- **Security reminder:** the client must refresh *unconditionally* and must not reveal failures (see the CCA note above).

## Encrypted linear regression (`examples/regression.js`)
- The server computes XᵀX and Xᵀy as encrypted dot products: one multiplicative level, exact to ≈ 2^60 via CRT. The client decrypts (d+1)(d+2)/2 + (d+1) numbers and solves the normal equations.
- **Measured** at n = 2^18, d = 6 (+ intercept): 35 encrypted dots.
  - The statistics are bit-exact against BigInt, and the fitted weights match the true ones to 3 decimals.
  - Server: **8.5×** a warmed plain-JS computation of the same statistics, after the dot kernel fixes (it was 15.9×).
  - Why: two CRT primes × ≈ 4–5× per ℓ = 3 dot, and each dot re-reads both columns from memory.
  - Levers: a batched Gram kernel reading each block once (cuts memory traffic ≈ D/2×), and a single prime when the totals fit in 30 bits.
- This is the workload shape where FHE is closest to native: big data on the server, one multiplicative level, and small sufficient statistics returned to the key holder.

**Plaintext inputs in the tracer:** `compile(fn, { plainInputs: [i] })` marks input i as a server-known plaintext (degree 0). `add`, `mul` and `dot` with it lower to `addPlain` / `mulPlain` (no degree growth), and plaintext-only arithmetic is rejected (do that in ordinary JS). Plans carry `plainInputs`. Over HTTP, plaintext inputs are sent as raw Int32 LE and encoded once on the server. Tested: w·x⁴ + x with public w, exact with one refresh round trip.

## Keys and stored data
- **Key persistence:** `client.saveKey(path)` writes the secret key (mode 0600; it refuses to overwrite). `new Client({ key: path | Buffer })` loads it in a later process. Format "BGK2": parameters, key id, then ternary coefficients, validated on load. **Anyone with the key file can decrypt everything encrypted under it.**
- **Encrypted column store** (`server.js`, `examples/store_client.js`): `PUT /col/<name>` stores a validated seeded ciphertext in `DATA_DIR`, and plans reference stored columns with `columns: { "<input index>": "<name>" }`. The client uploads once and keeps only its key.
  - Measured on loopback, n = 2^16: 2 columns uploaded in 78 ms; 3 queries on stored data in 40 ms; all exact.
  - Set `FHE_TOKEN` (bearer auth) and put TLS in front before exposing it. `DELETE /col/<name>` removes a column; the total store is capped by `MAX_STORE` (default 8 GiB).

## Leveled compiler: write JS, run it encrypted on a server with no secret (`node-addon/leveled.js`)
```js
const { compileLeveled, select, LClient, LServer } = require('./node-addon/leveled');
const plan = compileLeveled((a, b) => select(a.sub(b).lut(-7, 7, v => v > 0), a.sub(b), b.mul(3))); // a > b ? a - b : 3b
const client = new LClient(plan);                   // key holder: picks L from the plan's depth
const server = new LServer(plan, client.keys());    // evaluation (+ Galois) keys only
const out = server.run(client.encrypt(A), client.encrypt(B));  // arrays of any length (16384-slot blocks)
client.decrypt(out);                                // Int32Array, exact (values mod 65537, centered)
```
- **Operations:** `add`, `sub` and `mul` (with values or integers), `neg`, `square`, `lut(lo, hi, f)` (any function on a small integer domain), `sum()` (the total, usable further on the server) and `select(c, a, b)`. Plaintext server-side inputs are declared with `{ plainInputs: [i] }`.
- **The compiler** tracks depth and picks the number of levels; it refuses programs deeper than 12. It also tracks whether the padding slots are still zero, and masks them before a `sum` when they may not be.
- **Multiple outputs.** A function may return an array of results. `run` and `runAsync` then return an array, `client.decrypt` decrypts each one, and `encodeOut`/`decodeOut` carry the array.
- **Fusion.** The compiler rewrites linear code into fused kernels:
  - add trees of encrypted × plaintext-array products become one plaintext dot (`lDotPlain`);
  - add/sub trees with scalar products, including nested ones and a trailing constant, become one scalar combination (`lLinComb`).
  
  Both cost a single switch. A plaintext array may also be added to or subtracted from an encrypted value. The scalar-weight 8 → 8 → 4 network written as ordinary JS (`x[j].mul(w)` and `.add`) runs 16384 inferences in about 19 ms on 4 pool threads (the hand-written natives take about 14 ms; a warmed JS loop takes 3 ms).
- **One-hot inputs** make logic cheap (research/free-noise/14). Declare them with `compileLeveled(fn, { onehot: { 0: [0, 7], 1: [0, 7] } })` and upload with `client.encrypt(values, { onehot: [0, 7] })`, one indicator array per domain value.
  - `x.map(f)` applies any unary function with **no** ciphertext product.
  - `table(x, y, f)` applies **any** binary function with one product at depth 1. For two 3-bit inputs that is about 4 ms per 16384 elements at L = 2, roughly 250 ns per element, against about 4 µs through `lut`.
  - The cost is k× more upload.
- **Masked uploads** move nearly all upload bytes off the online path (research/free-noise/15).
  - `new SegClient(app, { masked: true })`, then `remote.prepare(rows)` ahead of time.
  - `remote.run(cols)` then sends log2(B) bits per one-hot value and log2(t) bits per plain value, the inputs blinded by one-time random masks whose encryptions went up earlier.
  - Premium app, 16384 rows: online upload 16.9 MB → 49 KB; the server pays one extra level and ~3 ms per digit.
- **Packed small runs** (research/free-noise/15) put a whole request in one ciphertext; the server rotates the inputs apart.
  - `new SegClient(app, { packed: true })`: runs of at most `packRows()` rows (128 for the premium app) then upload one ciphertext.
  - Premium app, one row: 459 KB instead of 17 MB per request; server ~125 ms; 24 MB of rotation keys (baby-step/giant-step), uploaded once.
- **Both together:** `new SegClient(app, { masked: true, packed: true })`, with `prepare(rows)` ahead of each run.
  - Premium app, one row: **110 bytes per request**, ~35 ms of server time online.
  - A 524 KB mask is uploaded ahead of time; the server prepares it on arrival.
- **Concurrency.** `await server.runAsync(...)` gives the same result as `run`. It runs the heavy operations (products, dots, tables, slot sums, deserialization) on the libuv pool, so independent nodes and blocks overlap. Size the pool with `UV_THREADPOOL_SIZE`, for example the vCPU count. A 24-bit compare takes about 13 µs per element with `run`, 6 µs on 4 threads and 5.4 µs on 12. `FHE_THREADS=n` also splits each operation's limbs across n rayon threads, which mostly helps single large operations. It defaults to 1.
- **Ordinary JavaScript** (`node-addon/jsfront.js`, `require('fhe-runtime/js')`). `compileJS(fn, { inputs: { age: [0, 99], income: [0, 200] } })` parses the function with acorn and rewrites only its operators. Loops, local functions and plain constants run at compile time.
  - `+ - *` on encrypted values are real products, with the value ranges tracked. A possible wrap mod t is refused unless `{ wrap: true }`.
  - Comparisons, ternaries, `&& || !`, `Math.*`, `/` and `%` by constants, and your own functions of one encrypted value build a lazy function. It becomes one table lookup (at most 1025 entries) only when it meets another encrypted value or is returned. A whole loop over one value therefore collapses into a single table, and on a one-hot input everything is free.
  - `if`/`while` on an encrypted value, division by an encrypted value, and tables that are too wide are refused with a hint.
  - **Upload size.** Digit inputs travel as one-hot ciphertexts (k − 1 per digit of k values), about 20·L bytes per row each. Raw inputs used only through comparisons, min/max or steps are sent in base `inputRadix` (default 4; 2 for the smallest upload, 0 for base 16 and the least server time).
  - **Value width.** By default `compileJS` picks the plaintext modulus (`t: 'auto'`): 65537 when every value fits in ±32768, otherwise 163841, 557057 or 786433 (up to ±393216). A larger t allows fewer products per segment (12, 7, 5 and 5 respectively), so wide programs may need more segments. `compileLeveled(fn, { t })` takes the same moduli.
  - **An app in a few lines** (`examples/js_app.js`). `const remote = await new SegClient(compileJS(fn, { inputs })).connect(url)` uploads the keys of each segment once. `await remote.run(columns)` then returns the plain results, and `remote.close()` deletes the keys from the server. The server only ever holds evaluation keys and ciphertexts.
- **Digit inputs** (`{ digits: [lo, hi] }`, base `radix` = 16, at most 3 digits) arrive as one-hot digits.
    - Comparisons with constants or with another digit value are digitwise (n − 1 products), and so are `Math.min`/`max`.
    - Any other function of the value is a nested one-hot table, at depth ≤ 2.
    - A *computed* value too wide for a table is cut there, and the key holder re-encodes it as digits during the refresh.
    - `examples/radix_compare.js`: `min(x, 2000)` on x ∈ [0, 4095] takes 26 ms per 16384 slots at L=4. A single LUT over 1025 values takes 4.5 s at L=13.
  - The output is a segmented program, so any depth works. `tests/jsfront.js` checks 14 programs against the same function run natively, plus 5 refusals.
- **Client encryption on the pool, half the upload.** `LClient.encryptAsync` (used by `SegClient`) encrypts on the libuv pool. Each job uses its own OS-seeded randomness and only reads the context. It emits `BGS1` ciphertexts: the uniform mask goes as its 32-byte ChaCha20 seed and the server expands it, so a fresh ciphertext is half the size. `lDeserialize` accepts both `BGS1` and `BGL1`.
- **Any depth** (`node-addon/segmented.js`). `compileSegmented(fn, { maxDepth })` splits a program at refresh points into leveled segments of at most `maxDepth` levels, each with its own keys. `new SegClient(prog).run(inputs, (k, enc) => server_k(enc))` drives the segments. Between segments the key holder decrypts the values that cross a cut and encrypts them afresh, one-hot values as one-hot. Over HTTP each segment is a `/leveled/keys` session (`examples/leveled_client.js`). `tests/segmented.js` checks five programs, including a LUT applied 5 times (5 segments) and a running max over one-hot digits whose one-hot values cross cuts.
- **Affine folding into tables.** `lut` over `k·x + c` becomes a `lut` over `x` on the preimage domain. That saves the scale's level and shrinks the table.
- **Over HTTP** (`examples/server.js`): `POST /leveled/keys` takes the plan JSON and the evaluation keys and returns a key id. `POST /leveled/run/<id>` takes encrypted inputs and returns the encrypted result. `PUT /leveled/col/<name>` stores an encrypted (or one-hot) input, `encodeInput(x)`, under the column quota. A run input `{ stored: '<name>' }` uses it, so data is uploaded once and queried many times. `DELETE /leveled/keys/<id>` drops a key set, and at most `MAX_LKEYS` key sets are held. Plans arrive as JSON and are validated and recompiled (`fromJSON`), so no client code runs on the server. `examples/leveled_client.js` runs compare, select, square, total and subtract over 25000 elements, exact, in about 0.3 s per round trip.
- `tests/leveled_compiler.js` checks seven programs exactly against plain JS: comparisons and select over 2 blocks, polynomials, sums with masking, ReLU, plaintext weights, and x^8.

## Leveled mode (server-side depth, `lContext` / `lMul`)
A second scheme in the same addon: leveled BGV with relinearization and modulus switching. The server goes deep **without a round trip to the client**, using only an evaluation key. It is the leveled scheme from research/free-noise/13; code in `bgv31/src/leveled.rs`.

```js
const n = require('./node-addon/fhe31.node');
const cli = n.lContext(6);                        // client: secret key, 6 limbs (about 5 products deep)
const evkBytes = n.lEvk(cli);                     // send to the server once (~4 MB at L = 6)
const srv = n.lContext(6, true);                  // server: no secret
const evk = n.lLoadEvk(srv, evkBytes);
const x = n.lDeserialize(srv, n.lSerialize(n.lEncrypt(cli, Int32Array.of(1, 2, 3))));
const y = n.lAdd(srv, n.lMul(srv, x, x, evk), x);  // x^2 + x on the server
n.lDecrypt(cli, n.lDeserialize(cli, n.lSerialize(y)), 3); // [2, 6, 12]
```
- `lMul` relinearizes and switches down one level. The higher operand is switched down to match first.
- `lDot(srv, xs, ys, evk)` computes Σ xᵢ·yᵢ with **one** relinearization (lazy relin). The tensor products accumulate in fused AVX2 u64 accumulators. A 16-term dot costs 213 ns/slot at L = 3 (about 13 ns per encrypted product) versus 2.4 µs with a relin per product. Use it for every inner product and matrix row.
- Plaintext weights: `p = lEncodePlain(srv, Int32Array)` (the server can encode; no secret needed), then `lMulPlain(srv, x, p)` or `lDotPlain(srv, xs, ps)` for Σ xᵢ·pᵢ with one switch (a matrix row times an encrypted vector). A 16-term row costs 81 ns/slot at L = 3. `lAddPlain(srv, x, Int32Array)` adds a bias and uses no level.
- Totals on the server: `gk = lLoadGaloisKeys(srv, lGaloisKeys(cli))` (14 keys, about 9 MiB at L = 3), then `lSumSlots(srv, x, gk)` puts the sum of all 16384 slots into every slot. It uses no level. It costs about 30 ms per ciphertext at L = 3, or 67 ms at L = 6 (14 key switches).
- Logic on the server: `lLut(srv, x, lo, values, evk)` evaluates any table f(x) for x in [lo, lo + n), through an interpolating polynomial over Z_t; `lPoly(srv, x, coeffs, evk)` evaluates a polynomial directly. Depth is ⌈log2(n − 1)⌉ + 1 levels.
  - `examples/leveled_compare.js` computes `a > b ? a − b : 3b` for 16384 encrypted pairs of 3-bit integers, exact, at about 4 µs per element at L = 7. That is about 4·10³× native: logic is still the expensive part.
  - `lSub` and `lMulScalar` are available; scalars are centered mod t, so the noise grows by |k| and never by t − 1.
- `lAdd` aligns levels and message factors. The higher operand is scaled before it is switched down; at equal levels both are scaled by a short lattice pair of about √t, so the noise stays small.
- Each product costs one 31-bit limb. When `lInfo(x).level` reaches 1, no more products are possible.
- 16384 slots per ciphertext. Plaintext modulus 65537 (default build only; `tbig` builds can't go leveled).
- Cost: about 150 ns per slot per product at L = 3, 340 at L = 6, 740 at L = 10 (`tests/leveled.js`, `cargo test leveled_bench -- --ignored`).

**Example: `examples/leveled_mlp.js`.** A 2-layer network (8 → 8 → 4, square activation) runs over 16384 encrypted inputs on a server that holds no secret, with L = 4. Results:
- exact against plain JS;
- against a **warmed** single-threaded JS loop (2.9–3.0 ms; the earlier 9–10 ms figure was a cold, unwarmed loop): 35–38 ms on one thread (**about 12×**), and 13.9–14.5 ms with the independent products on 4 pool threads (**about 4.6–4.9×**, 0.85 µs per inference). The weights are encoded once, at model load;
- 512 KiB per encrypted input column and a 2.5 MiB evaluation key.

The non-leveled API stays the faster path for shallow programs: about 7× native per op, with the client refreshing.
