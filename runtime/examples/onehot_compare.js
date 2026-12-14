// 24-bit encrypted comparison from one-hot 3-bit digits (unattended, leveled): per-digit sign and equality tables
// (one product each), then a balanced merge (s_hi + e_hi * s_lo, e_hi * e_lo). Exact; about 13 us per element.
const L_ = require(require('path').join(__dirname, '../node-addon/leveled.js'));
let seed = 7; const rnd = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
const D = 8, len = 16384; const A = Int32Array.from({ length: len }, () => Math.floor(rnd() * 2 ** 24)), B = Int32Array.from(A, (a, i) => (i % 3 === 0 ? a ^ (1 << (i % 24)) : Math.floor(rnd() * 2 ** 24)));
const digits = (X, d) => Int32Array.from(X, (x) => (x >> (3 * d)) & 7);
// sign(a - b) = sum_d s_d * prod_{e > d} eq_e  (s_d = sign of digit difference); suffix products by a balanced tree
const fn = (...ds) => { const s = [], eq = [];
  for (let d = 0; d < D; d++) { s.push(L_.table(ds[d], ds[D + d], (x, y) => Math.sign(x - y))); eq.push(L_.table(ds[d], ds[D + d], (x, y) => +(x === y))); }
  // (s, e) pairs merged: (s_hi, e_hi) o (s_lo, e_lo) = (s_hi + e_hi * s_lo, e_hi * e_lo)
  let nodes = s.map((v, d) => ({ s: v, e: eq[d] }));
  while (nodes.length > 1) { const nx = []; for (let i = 0; i < nodes.length; i += 2) { const lo = nodes[i], hi = nodes[i + 1];
    nx.push({ s: hi.s.add(hi.e.mul(lo.s)), e: hi.e.mul(lo.e) }); } nodes = nx; }
  return nodes[0].s; };
const plan = L_.compileLeveled(fn, { onehot: Object.fromEntries(Array.from({ length: 2 * D }, (_, i) => [i, [0, 7]])), arity: 2 * D });
const cl = new L_.LClient(plan), sv = new L_.LServer(plan, cl.keys());
const enc = [...Array.from({ length: D }, (_, d) => cl.encrypt(digits(A, d), { onehot: [0, 7] })), ...Array.from({ length: D }, (_, d) => cl.encrypt(digits(B, d), { onehot: [0, 7] }))];
(async () => {
sv.run(...enc); const t0 = process.hrtime.bigint(); const res = sv.run(...enc); const ms = Number(process.hrtime.bigint() - t0) / 1e6; const out = cl.decrypt(res);
await sv.runAsync(...enc); const t1 = process.hrtime.bigint(); const out2 = cl.decrypt(await sv.runAsync(...enc)); const ms2 = Number(process.hrtime.bigint() - t1) / 1e6;
let bad = 0; for (let i = 0; i < len; i++) if (out[i] !== Math.sign(A[i] - B[i])) bad++;
for (let i = 0; i < len; i++) if (out2[i] !== out[i]) bad++;
console.log(`algebraic 24-bit compare: L = ${plan.levels}, depth ${plan.depth}, bad ${bad}, run ${ms.toFixed(0)} ms = ${(ms * 1e6 / len).toFixed(0)} ns/element; runAsync (UV_THREADPOOL_SIZE=${process.env.UV_THREADPOOL_SIZE || 4}) ${ms2.toFixed(0)} ms = ${(ms2 * 1e6 / len).toFixed(0)} ns/element`);
if (bad) process.exitCode = 1;
})();
