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
