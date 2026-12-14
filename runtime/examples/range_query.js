// Range predicates without encrypted comparison: the key holder encrypts thermometer columns
// th_c[i] = [x_i > c] for a fixed grid of thresholds c. Then, for any grid threshold,
//   COUNT(WHERE x > c) = sum(th_c),  SUM(y WHERE x > c) = dot(y, th_c),  and bucket queries are differences.
// The server never compares anything; each query is one encrypted reduction.
const fhe = require('../node-addon/fhe31.node');
fhe.init();
const n = 1 << (+process.argv[2] || 18), grid = [10, 20, 30, 40, 50, 60, 70, 80, 90];
const x = new Int32Array(n), y = new Int32Array(n);
for (let i = 0; i < n; i++) { x[i] = (i * 7919) % 100; y[i] = (i * 31) % 3; }
// client: encrypt y and the thermometer columns
const tEnc = performance.now();
const Y = fhe.encrypt(y);
const TH = grid.map((c) => { const col = new Int32Array(n); for (let i = 0; i < n; i++) col[i] = x[i] > c ? 1 : 0; return fhe.encrypt(col); });
const encMs = performance.now() - tEnc;
// server: one dot per query
const T = 65537, center = (v) => { let r = ((v % T) + T) % T; return r > T / 2 ? r - T : r; };
let ok = true, serverMs = 0, plainMs = 0;
for (let k = 0; k < grid.length; k++) {
  const s0 = performance.now(); const enc = fhe.dot(Y, TH[k]); serverMs += performance.now() - s0;
  const got = fhe.decryptTotal(enc);
  const p0 = performance.now(); let want = 0; for (let i = 0; i < n; i++) if (x[i] > grid[k]) want += y[i]; plainMs += performance.now() - p0;
  if (got !== center(want)) { ok = false; console.log(`threshold ${grid[k]}: got ${got} want ${center(want)}`); }
}
console.log(`n=${n}, ${grid.length} range queries SUM(y WHERE x > c): all correct=${ok}`);
console.log(`server ${serverMs.toFixed(1)} ms total vs plain JS (branchy loop, includes JIT warm-up) ${plainMs.toFixed(1)} ms; client encrypted ${grid.length + 1} columns in ${encMs.toFixed(0)} ms`);
