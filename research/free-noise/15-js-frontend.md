# 15. Ordinary JavaScript in, segmented encrypted programs out

Runtime: `node-addon/segmented.js` and `node-addon/jsfront.js`. Tests: `tests/segmented.js` and `tests/jsfront.js`. Every result is compared exactly with the same function run natively.

## Design

- **Operator rewrite only.** acorn parses the function. Binary and unary operators, `&&`/`||`, ternaries, compound assignments and calls become helper calls; everything else runs natively at compile time. That includes loops with plain bounds, local helpers and constants passed through `scope`.
- **Range tracking.** Each encrypted value carries [lo, hi]. A result that could leave ±32768 would wrap mod t, so it is refused unless the caller opts into modular arithmetic.
- **Lazy single-value functions.** Anything other than `+ - *` (comparisons, `Math.*`, `/ %` by constants, user functions) builds a closure over one base value. It becomes a table (a LUT, a polynomial of degree < 1025) only when it meets a second encrypted value or is returned. A loop over one value therefore costs one table however many iterations it has. On a one-hot base the closure is a free plaintext-scalar map.
- **Two-value comparisons** reduce to a function of the difference, so one table.
- **Segmentation.** The raw graph is split greedily so that each segment's estimated depth is ≤ maxDepth. Values crossing a cut are decrypted and freshly encrypted by the key holder, which costs about 120 ns per slot plus one round trip. One-hot values cross as one-hot. Each segment is an ordinary leveled plan with fusion and elision, so it runs over the existing `/leveled` routes.

## Measured (5000 elements of a 16384-slot batch, async, 4 pool threads)

| program | segments / levels | time |
|---|---|---|
| `3xy − 2y + 7` | 1 / L5 | 19 ms |
| one-value ternary chain (one table over 100 values) | 1 / L10 | 0.3 s |
| loop of 6 iterations on one value (collapses to one table) | 1 / L8 | 0.11 s |
| one-hot input, `(x³) % 17` | 1 / L2 | 29 ms |
| `min(income · risk(age), 450)` | 2 / L12+L12 | 2.3 s |
| `v = (v·y) % 13 + x`, 4 times | 4 / L12×3+L10 | 1.5 s |

## Honest reading

- Linear and low-degree arithmetic is cheap: one-hot programs take tens of ms per 16k-slot batch.
- Programs that mix two wide-range values through a nonlinear step cost seconds per batch. Each such step is a LUT over the product's range (here 601 values), which at L=12 dominates.
- That remains the central gap to "≤10× native". Narrowing it needs either:
  - cheaper wide-range nonlinearity (digit decomposition, then one-hot digits and tables over digits);
  - or accepting client refreshes as the nonlinearity itself: the key holder evaluates the step during the refresh. That is client-aided computation, not FHE, and would be labelled as such.
- Next experiment: digit-decomposed comparison. Split p ∈ [0, 600] into base-25 digits with two small LUTs, then compare digitwise with one-hot tables. Measure it against the single 601-entry LUT.

## Result: radix one-hot beats the wide LUT by 170×

Benchmark: `examples/radix_compare.js`, a full 16384-slot batch, 4 pool threads.

| method | range | levels | time | vs plain JS (0.17 ms) |
|---|---|---|---|---|
| single LUT, `min(x, 500)` | x ∈ [0, 1024] | L = 13 | 4468 ms | ~26 000× |
| 3 one-hot hex digits, `min(x, 2000)` | x ∈ [0, 4095] | L = 4 | 26 ms | ~150× |

How the radix version works:
- Per digit, `gt_k = [d_k > c_k]` and `eq_k = [d_k = c_k]` are free unary maps on one-hot digits.
- `x > C` is `gt2 + eq2·(gt1 + eq1·gt0)`: 2 products.
- `x` itself is `Σ 16^k d_k`, also free.
- The select costs 1 product.

So the nonlinear step costs 3 products whatever the range.

**Consequence for the architecture.** A segment cut is already a client refresh. Each refresh can re-encode a crossing value as one-hot digits instead of as one ciphertext. Inside a segment, arithmetic then stays on values and comparisons stay digitwise. Only the digits of a *computed* wide value would need an expensive server-side extraction. The planner should cut right there.

Cost of this: upload and refresh bandwidth grow by B·d ciphertexts per value (48 for 3 hex digits).

**Next steps:**
- a radix mode in compileJS: digit inputs, digitwise comparisons of digit values with constants and with each other, and cuts placed before comparisons of computed values;
- re-measure the scoring program.

## Progress on the scoring program

`min(income · risk(age), 4500)`, full 16384-slot batch, 4 pool threads. Time includes client encryption, server and decryption.

| step | time |
|---|---|
| plain encrypted inputs, wide LUTs (age ≤ 99, income ≤ 200) | 2280 ms |
| digit inputs, nested one-hot tables, product re-digitized at a refresh (income ≤ 3000) | 1155 ms |
| + piecewise-linear functions as digitwise thresholds | 744 ms |
| + Montgomery-form secret in encryption (2.33 ms per L6 ciphertext, was 4.6) | 393 ms |
| + client encryption on the libuv pool | 185 ms |
| + lazy constant comparisons and case splits: one segment, no refresh | 113 ms (server 46 ms) |

Plain JS takes 0.11 ms, so this is ~1000× native end to end and ~420× on the server alone.

How the last step works: `risk(age)` takes 3 values, so `income · risk` stays a case split Σ_v [risk = v]·(income·v). `min(·, 4500)` applies per branch. Each branch is a piecewise-linear function of income's digits, and each indicator is a step function of age's digits.

What remains:
- **Client:** 80 one-hot encryptions per batch. Possible cuts: seed-compressed masks, or deriving the last indicator as 1 − Σ others.
- **Server:** about 10 products at L=5.

## Cost model: digits by default

`compileJS` now chooses an encoding per nonlinear step with a rough cost model counted in relinearized products. A client refresh is priced at 12, standing in for a round trip plus re-encryption.
- **Table over a raw input:** a wide LUT over n values costs about 2√n products at high depth. Digits are free when the value is a raw input (the client encodes them), so raw inputs switch to digits for any table over more than 4 values.
- **Table over a computed value:** a refresh is used only when it costs less than the LUT.
- **Case split vs refresh:** a case split (Σ_v [sel = v]·branch_v) keeps the linear expression it came from. When forced, it compares the branch costs, estimated by counting linear pieces of each branch over its digits, with a refresh plus one function of the re-digitized expression.
- **Cheap shapes:** affine functions of computed values (including all functions of booleans) need no table. A select's range is the union of its branches, so later tables stay narrow.
- **Two raw inputs:** comparisons and min/max are digitwise over the inputs' common range.

`tests/jsfront.js`, plain encrypted inputs, 5000 rows (a 16384-slot batch), local:

| program | before (wide LUTs) | now |
|---|---|---|
| ternary chain on one value | 308 ms | 18 ms |
| user function of one value | 296 ms | 13 ms |
| relu, clamp, integer division | 130 ms | 12 ms |
| logic `&& || !` over two values | 798 ms | 37 ms |
| scoring with plain inputs | 2280 ms | 57 ms |
| `v = (v·y) % 13 + x`, 4 times | 1500 ms | 305 ms |
| tax brackets with a dependants deduction (digit inputs) | — | 215 ms (2 segments) |

## Fuzzing

`tests/jsfuzz.js` generates random programs over arithmetic, comparisons, ternaries, `&&`/`||`, min/max/abs, and `/` and `%` by constants. Inputs are 1–3 values, plain or digit-encoded. Each program is compiled, run and compared exactly with native JS.
- **Narrow ranges:** 210 programs across 16 seeds, all exact. Identity and constant results now compile to encrypted outputs instead of being refused.
- **Wide ranges (`WIDE=1`, up to ~1500 values):** 34 of 40 exact. The 6 refusals are all possible wraps: an intermediate or result outside ±32768 under t = 65537.

**Known limit:** values must fit in 16 bits signed. The ways past it are:
- CRT over several plaintext moduli, with one plan per t (needs leveled builds for other t);
- digit arithmetic with carries, so that a wide value never exists as one slot value.

## Wider values: the plaintext modulus per plan

The leveled backend now takes t at runtime: `LCtx::new_t`, `lContext(levels, public, t)`, `compileLeveled(fn, { t })`, with `plan.t` carried in the plan JSON. t must be a prime ≡ 1 mod 2N below 2^20, i.e. one of 65537, 163841, 557057, 786433.

`compileJS` (`t: 'auto'`) tries these in order and keeps the first whose ±(t−1)/2 holds every value the range analysis finds.

The cost is depth, measured in the bgv31 `t_depth` test as a chain of worst-case squarings on 13 levels:

| t | exact to depth | segment depth cap |
|---|---|---|
| 65537 | 12 | 12 |
| 163841 | 8 | 7 |
| 557057 | 6 | 5 |
| 786433 | 6 | 5 |

The noise after each product, relinearization and switch grows with t, and above 65537 it no longer settles at a floor. In addition, the last 31-bit limb is too small to decrypt at t > 65537 (`t_dot`), so those plans get one extra level and end at level ≥ 2.

Wide fuzzing (inputs up to ~1500 values, 14 seeds): 133/140 exact (before: 34/40 at t = 65537), 7 refused for values beyond ±393216, none wrong. One bug the fuzzer found: `Math.min(...vals)` over a ~330k-value domain overflowed the stack.

**Beyond 2^19:** CRT over two plans works for ring operations only. Comparisons and tables need the value itself, so they would need digit arithmetic with carries.

## Upload size

Measured on the premium app (3 inputs, 16384 rows, one segment, L5): the client uploads **21.9 MB**, about 1.3 KB per row, against 12 bytes of plaintext. The server computes for about 28 ms. Over a 40 Mbit/s home uplink the upload alone takes about 4 s, so for a remote deployment upload, not server time, is the bottleneck.

- **Size of one ciphertext:** seeded (BGS1), so L × 16384 × 4 bytes = 20·L bytes per row per ciphertext.
- **Number of ciphertexts:** one per indicator of each one-hot digit. Compact one-hot inputs (k − 1 parts, with the server rebuilding the last as 1 − Σ) are now the default. That cut the premium upload from 76 to 70 ciphertexts.
- **Tried: charging uploads in the cost model (wide LUTs over raw values instead of digits):** fewer ciphertexts but L5 → L11, because deep LUTs raise every ciphertext's limb count. Upload 29.6 MB (larger), server 12× slower. Rejected: digits are the better choice even counting bandwidth.
- **Smaller radix:** no effect yet, because the 3-digit limit on nested tables raises the base back to ~15 for 12-bit inputs.

Open directions:
- **Transciphering** (the client sends values masked by a keystream over F_t; the server evaluates the cipher homomorphically). The upload is then about plaintext size, but it costs depth and server time. Ciphers designed for F_65537 exist (PASTA family); their affine layers are heavy (dense matrices).
- **Binary or radix-4 digits** with more than 3 digits: an n-bit input then costs n ciphertexts instead of ~15·n/4.
- **Inputs that are only ever compared with constants:** comparisons need only the client's digit indicators of the top digits.

### Small digits for raw inputs (`inputRadix`, default 4)

A raw input whose function is piecewise (comparisons, min/max, steps; the same test as the piecewise path) is now encoded in base `inputRadix` with any number of digits. Digitwise comparisons combine (gt, eq) pairs as a balanced tree, so depth is log2(digits) and not digits − 1. Other functions keep the base-16, ≤3-digit layout.

Premium app, 16384 rows:

| inputRadix | levels | upload | server |
|---|---|---|---|
| off (base 16) | 5 | 21.9 MB | 27 ms |
| 8 | 6 | 18.4 MB | 43 ms |
| 4 (default) | 6 | 12.0 MB | 50 ms |
| 2 (bits) | 6 | 8.6 MB | 119 ms |

Over a 40 Mbit/s link, radix 4 saves about 2 s of upload for about 23 ms more server time. In a datacenter (1 Gbit/s) the options are about even.

## Piecewise digit-separable functions

A function is digit-separable in base B when f(x) = Σₖ hₖ(dₖ(x)), where dₖ is the k-th digit of x − lo. Over one-hot digits such a function costs nothing: it is a sum of plaintext maps of the indicators. This family includes:
- linear functions;
- floor division and remainders by divisors of B^k (floor(x/10) and x % 10 in base 10; floor(x/5) in base 10 = 2·floor(x/10) + floor(d₀/5));
- digit sums;
- anything per digit.

`sepFit` splits the domain greedily into maximal runs that are separable modulo t. The test is exact Gaussian elimination mod t over the n·B one-hot features; consistency mod t is exactly what decryption needs, since results lie within ±t/2. Each run start costs one digitwise threshold (a balanced tree) and one product.

**Layout choice:** `force` now chooses a value's layout among base `radix` (≤ 3 digits, any table), base `inputRadix` and base 10 (any number of digits, piecewise or separable only). The cost is estimated products plus `uploadWeight` (default 1) per uploaded ciphertext.

Tax brackets with floor divisions (`(income, deps)`, 16384 rows; the refreshed taxable income now goes in base 10):

| | server | total (local) | upload |
|---|---|---|---|
| before | 124 ms | 150 ms | 13.1 MB |
| now | 30 ms | 49 ms | 8.6 MB |

`uploadWeight = 4` shows that the model still ignores depth: it chose an L11 layout for the premium app (server 275 ms). Levels should enter the cost, since they multiply both compute and upload.

## Table rows, common subexpressions, and a factor pitfall

- **Common subexpressions:** `compileLeveled` merges nodes with the same op, operands and constants. `x > y`, `x <= y`, `x === y` and `Math.max(x, y)` now share their per-digit tables.
- **Mode-shifted rows:** a table row over a one-hot operand is m + Σ (row − m)·[y = b], with m the row's most common entry, because the indicators sum to 1. For comparison rows this halves the terms.

Effect on two 12-bit digit inputs with four results (`[x > y, x === y, max, x <= y]`): server 112 → 62 ms; `lDot` 18 → 6, linear combinations 138 → 54.

**Pitfall** (found by the 24-bit comparison test): writing a constant row as a trivial ciphertext gave that table's product a different message factor from its sibling indicators. A later linear combination of the indicators at the last level then needed scalars ~t/2 to align the factors, and the noise overflowed the single 31-bit limb. Constant rows now stay combinations of the indicators, which share one factor.

The general hazard remains: combining values with different factors at level 1 costs log2(t) bits of noise. Factor choice in `lDot` (the first pair decides) could be made canonical per one-hot group.

## Masked uploads: offline masks, a few bits online

Upload size is the bottleneck for a remote server: the premium app sends 16.9 MB per 16384 rows, nearly all of it seeded one-hot ciphertexts.

**The idea:** split each input into an offline half (sent ahead of time) and an online half (a few bits per value).

- **Plain input x:** offline Enc(r) with r uniform mod t; online s = x − r mod t, sent in the clear. The server computes Enc(r) + s, a plaintext add that uses no level.
- **One-hot input x in [lo, lo+B):** offline Enc([r = k]) for k < B (compact, B−1 parts), r uniform in [0, B); online s = (x − lo − r) mod B, log2 B bits. The server rotates the indicators slot by slot: [x = j] = Σ_k [s = j − k]·[r = k]. That is B encoded 0/1 masks and B plaintext dots (`lShiftOneHot`, a fused native op on the pool).

**Security:** s is uniform and independent of x, given r hidden under RLWE: a one-time pad. Each mask is single-use, enforced on both sides:
- the client refuses to reuse a secret;
- the server deletes a mask on use and refuses any id it has seen before.

**Cost:**
- **Level:** a plaintext product with a per-slot 0/1 vector grows noise by about log2 t + 7 bits, about one limb. Masked contexts therefore carry one extra prime: masks are encrypted at L+1 and arrive at L, where the plan expects fresh inputs. Ordinary uploads at L+1 are switched down, so a masked context accepts both.
- **Server:** B=4, L6: 8.5 ms per digit block (4 encodes at 0.5 ms, 4 dots with mod switch at 1.35 ms).

Premium app, 16384 rows:

| | plain | masked |
|---|---|---|
| online upload | 16.9 MB | **0.049 MB** (345×) |
| offline upload | 0 | 19.7 MB |
| server | 44 ms | 91 ms |
| HTTP on localhost, online | 184 ms | 125 ms |

The server time grows because the client's encryption work moved into the shift. On any real uplink the online gain is seconds (16.9 MB at 100 Mbps is 1.35 s). Total bytes do not shrink; they move to idle time.

**Considered and set aside:** transciphering (e.g. Pasta-4 over Z_65537: no full-round algebraic break found; fault and side-channel attacks do not apply to a user's own client).
- It would shrink the total bytes as well. But its per-nonce random matrices need ~10k per-slot plaintext products per 524k keystream elements, about 7 µs of server time per element, roughly 2.6 MB/s of "bandwidth": no better than uploading.
- Precomputing the keystream offline helps, but then it is no better than masks, which are simpler and need no new cipher assumption.

API: `new SegClient(app, { masked: true })`, `remote.prepare(rows)` (offline), then `remote.run(cols)` as before. Server route: `POST /leveled/mask/<key id>`.

## Status against the ≤10× goal (2026-12-14)

Premium app, 16384 rows, one 4-thread machine:

| | time | vs native |
|---|---|---|
| native JS | 0.063 ms | 1× |
| FHE server | ~42 ms | **~660×** |

The FHE server runs at L6 with 9 relinearized products and 29 linear combinations. Its critical path is the chain of products that ANDs digit comparisons together.

A floor for this design: every ciphertext operation reads and writes 2·L·N words. At L≈6 that is ~12 words, ≥ 3 ns per slot per operation, before any key switching. A branchy function compiles to tens of such operations, so ~100+ ns per row against ~4 ns native: about 30× even if every key switch were free.

For branchy scalar logic, the 10× target is therefore out of reach with packed RLWE at these parameters; the remaining factor (660 → ~30) is key switching and the product chain.

Where 10× is plausible: arithmetic-dense work in which one ciphertext operation stands for many native operations, e.g. a plaintext-matrix by encrypted-vector product (one `dot_plain` per output, no key switch). Measuring that against native is the next honest check.

## Arithmetic-dense work: a plaintext integer matrix over encrypted columns

The test: 64×64 small-integer weights times 64 encrypted columns of 16384 rows (exact, L2). Laptop i7-9750H, shared and thermally throttled, so timings vary ±20%.

| implementation | time | relative |
|---|---|---|
| C `-O3 -march=native`, one thread | 7.0 ms | 1× |
| Node loop over Int32Arrays | 150–200 ms | 21–28× |
| FHE, 64 `lLinComb` calls, one thread | ~105 ms | ~15× C, ~0.6× Node |
| FHE, `lMatrix`, one thread | ~85 ms | ~12× C, **~0.45× Node** |
| FHE, `lMatrix` rows split over 4 jobs | ~27 ms | |

**Why `lMatrix`:** 64 separate linear combinations each stream all inputs, 16 MB (2 parts × 2 limbs × 64 × 64 KB), which exceeds L3. `lMatrix` (`LCtx::mat_small`) reads slot tiles of every input once per tile and serves all rows from L1, with signed 32×32→64 products summed in registers and one reduction per output tile (weights with Σ|w| < 2^29 per row).

**Cost per slot-multiply-add:** ~0.35 ns against C's 0.1 ns, and FHE does 4 of them per native one (two ciphertext parts, two limbs). The ~12× is that product. The kernel still runs ~3× above my port-count estimate; without `perf` (blocked by the machine's `perf_event_paranoid`) I left it there.

**So:** for linear algebra with plaintext weights, encrypted data runs within ~12× of vectorized C and faster than plain Node. The ≤10× target is in reach for this class of work. It is not in reach for branchy logic (see the status above).

## Packed small runs: one ciphertext per request

**The problem:** a request with one row costs as much as one with 16384. Premium: 17 MB upload (or 19.7 MB of masks), ~50 ms server. Each of the ~44 input parts (one-hot digit indicators) fills a whole ciphertext to carry one value.

**The fix:** for runs of n ≤ W rows, put all C parts into one ciphertext.
- Part c goes at rotation positions [cW, cW + n), in the order of one orbit of X → X³ (`slot_orbit`, derived from the t-NTT like `aut_perm`).
- W = 2^⌊log2(8192 / C)⌋, fixed at key time, so the keys do not depend on n.
- The server rotates part c to positions [0, n) with the Galois element 3^(cW), one key per part (`galois_keys_for`).
- Results are read from the same orbit positions; the other slots hold other parts' values and are ignored. Plans with slot sums are refused.
- Plaintext inputs are placed in orbit order by the server.

**Noise:** a key switch leaves noise near the post-mod-switch floor. Two rotated inputs in one product overflowed at L=2 (measured), so packed contexts take one spare level, like masked ones. The rotation's mod-down by P also drops that level (P·q_last at once).

**Hoisting:** all C−1 rotations of the one ciphertext share the digit decomposition and basis extension (the automorphism permutes NTT slots per modulus, so it commutes with both). Each rotation pays only the key products and the merged mod-down. Rotations are split into one chunk per pool thread.

Premium app, one row:

| | ordinary | packed |
|---|---|---|
| upload per request | 16.9 MB | **459 KB** (37×) |
| server | ~50 ms | ~120 ms (151 before hoisting) |
| one-time key upload | | 79 MB (43 rotation keys at L7) |

**Fewer keys:** baby-step/giant-step needs ~2√C keys: baby j·W for j < b = ⌈√C⌉, giant i·b·W. A part takes the giant rotation (hoisted from x, no switch), then a hoisted baby rotation with the merged switch. Premium: 12 keys instead of 43, 79 → 24 MB, with server time unchanged within noise (~125 ms).

## Masked and packed together: a request in a hundred bytes

Combining the two: one offline mask ciphertext holds random values for every packed part, and the online request is just the blinded values (log2 k bits per one-hot value, log2 t per plain value).
- The client's `maskPacked(n)` and `maskedPackedInput(args, secret)`; wire kind 7.
- The server's `storeMaskAsync` does the mask's rotations offline, as soon as the mask arrives (at most `maxPrepared`, default 4, held prepared: ~50 ciphertexts each).
- The run then only shifts. Each one-hot input costs b × (distinct shift values) plaintext products, not b², because masks of zeros are skipped.
- One row means one value per input: the shift is a relabeling, [x = j] = [r = j − s]. The prepared parts are already switched down to the plan's level, so the run does no arithmetic before the plan.
- Two spare levels (rotation, shift).

Premium app, one row, server on 4 threads:

| | upload per request | server, online |
|---|---|---|
| ordinary | 16.9 MB | ~50 ms |
| packed | 459 KB | ~130 ms |
| **masked + packed** | **110 B** (+ 524 KB mask ahead of time) | **~35 ms** |

Over localhost HTTP: ~51–56 ms end to end per request.

### A bug this found: input factors

BGV ciphertexts carry a message factor (mod switches multiply it by q⁻¹ mod t).
- **Before:** inputs arrived with factor 1 in ordinary mode, but with q⁻¹ in the spare-level modes (masked, packed). A plaintext product (factor F) and a ciphertext product (factor F²) then disagreed at the final add. Aligning them at the same level multiplies one term's noise by up to t/2.
- **Symptom:** masked uploads already failed on `table(x, y) + a·a + w·a` (w a plaintext input) at 2 levels. That code was committed. The new regression test is in tests/masked.js.
- **Fix:** every input now reaches the plan's level with factor 1, whatever path it took.
  - `lModSwitchKeep` scales by the dropped prime mod t before switching, so the switch divides that noise away.
  - The hoisted rotation's merged switch does the same.
  - `shift_onehot` scales its 0/1 plaintexts by the dropped prime. That costs no noise, because slot values are uniform in coefficient form either way.

## Caveat: where client-aided tricks stop being FHE

Masking pushed to its limit becomes trivial. With one row and a domain D of at most 16384 points:
- The client uploads Enc of the joint one-hot of r over D, offline.
- The server answers s = x − r with a single plaintext product: Enc([r = u]) ⊙ f(u + s) over all u. The client decrypts and sums.
- Online, that is one operation and no noise, but the server evaluates f on all of D in the clear.

For a stateless, public function the client could just compute f(x). Every per-request trick (masks, packing, offline rotations) shortens the path for a *request's parameters*. It does nothing for what FHE is actually for here:
- **Server-side state:** encrypted records uploaded once, then queried, updated and aggregated by many later requests, with no client work per record.
- **Computation heavier than the client wants to do.**

So the honest benchmark is **logic over stored encrypted data**: premium over 16384 stored rows is ~44 ms (~2.7 µs per row, ~10³× native), and linear algebra is ~12× vectorized C. The masked and packed modes are latency tools for the request path, not progress on that number.

## Lin combs are at the machine's bandwidth for their pattern

Single-threaded, the premium plan spends ~60–70% of server time in small-weight linear combinations over one-hot indicators. These are memory-bound by design: ~2.8 KB of ciphertext per row, against ~12 bytes natively.
- **Kernel:** now register-blocked. Each 8-slot block sums every input in registers with signed weights (`mul_epi32`) and one accumulator, plus a software prefetch.
- **Results:** 16 inputs at L7 went from 9.3 to ~11 GB/s; premium over 16384 rows from 87 to ~79 ms on one thread and 44 to ~40 ms on four.
- **Ceiling:** the same kernel in C reaches ~13–16 GB/s from DRAM with 4–32 streams, and drops to 6.7 GB/s at 64 streams (the prefetchers lose track). A bare single-stream sum reaches ~34 GB/s, but the widen, multiply and accumulator traffic cost the rest. So ≤ 1.5× is left here.
- **What remains is representation:** ciphertext expansion (2 log q / log t ≈ 31× at L7) times one-hot expansion (~15× for the premium inputs).
