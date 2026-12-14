// Comparison against a threshold chosen at query time, without refresh or relinearization:
// the client encrypts each value's base-B digits one-hot (D*B columns); the server evaluates
//   [x > c] = sum_i [x_i > c_i] * prod_{j>i} [x_j = c_j]     (degree D, relin-free)
// and returns COUNT(x > c) as an encrypted scalar. Needs ELL >= D (measured capacity: ell4 -> degree 5).
const fhe = require('../node-addon/fhe31_l4.node');
fhe.init();
const B = 16, D = 4, n = 1 << (+process.argv[2] || 14);
const xs = new Int32Array(n); for (let i = 0; i < n; i++) xs[i] = (i * 2654435761) % (B ** D) >>> 0;
// client: one-hot digit columns h[i][v][k] = [digit_i(x_k) == v]
const tE = performance.now();
const H = [];
for (let i = 0; i < D; i++) { H.push([]); for (let v = 0; v < B; v++) { const col = new Int32Array(n); for (let k = 0; k < n; k++) col[k] = (Math.floor(xs[k] / B ** i) % B) === v ? 1 : 0; H[i].push(fhe.encrypt(col)); } }
const encMs = performance.now() - tE;
// server: predicate for a public threshold c
function greater(c) {
  const cd = []; for (let i = 0; i < D; i++) cd.push(Math.floor(c / B ** i) % B);
  const gt = (i) => { let acc = null; for (let v = cd[i] + 1; v < B; v++) acc = acc ? fhe.add(acc, H[i][v]) : H[i][v]; return acc; }; // null if none
  let result = null, prefix = null; // prefix = prod_{j > i} [x_j = c_j]
  for (let i = D - 1; i >= 0; i--) {
    const g = gt(i);
    if (g) { const term = prefix ? fhe.mulAny(g, prefix) : g; result = result ? fhe.add(result, term) : term; }
    if (i > 0) { const eq = H[i][cd[i]]; prefix = prefix ? fhe.mulAny(prefix, eq) : eq; }
  }
  return fhe.sum(result);
}
const T = 65537, center = (v) => { let r = ((v % T) + T) % T; return r > T / 2 ? r - T : r; };
let ok = true, srv = 0;
for (const c of [0, 1000, 12345, 32767, 40000, 65000]) {
  const s = performance.now(); const enc = greater(c); srv += performance.now() - s;
  const got = fhe.decryptTotal(enc); let want = 0; for (let k = 0; k < n; k++) if (xs[k] > c) want++;
  if (got !== center(want)) { ok = false; console.log(`c=${c}: got ${got} want ${want}`); }
}
console.log(`n=${n}, B=${B}, D=${D}: 6 query-time thresholds, COUNT(x > c) all correct=${ok}`);
console.log(`server ${(srv / 6).toFixed(1)} ms per query = ${(srv / 6 * 1e6 / n).toFixed(0)} ns per element; client encrypted ${D * B} columns in ${encMs.toFixed(0)} ms`);
