// Encrypted (bgv31 backend) vs plain JavaScript, same data, warmed loops. Values mod 65537.
const fhe = require('./fhe31.node');
fhe.init();
const n = 1 << (+process.argv[2] || 20);
const x = new Int32Array(n), y = new Int32Array(n);
for (let i = 0; i < n; i++) { x[i] = (i * 7) % 100 - 50; y[i] = (i * 13) % 50; }
const mod = (v) => { const t = 65537; let r = ((v % t) + t) % t; return r > t / 2 ? r - t : r; };
function time(f, reps) { for (let i = 0; i < 3; i++) f(); const s = performance.now(); let r; for (let i = 0; i < reps; i++) r = f(); return [r, (performance.now() - s) / reps]; }
const te = performance.now(); const X = fhe.encrypt(x), Y = fhe.encrypt(y); const tenc = (performance.now() - te) / 2;
const rows = [];
{ const [p, tp] = time(() => { let s = 0; for (let i = 0; i < n; i++) s += x[i]; return s; }, 200);
  const [c, tc] = time(() => fhe.sum(X), 10); rows.push(['sum', tc, tp, fhe.decryptTotal(c) === mod(p)]); }
{ const [p, tp] = time(() => { let s = 0; for (let i = 0; i < n; i++) s += x[i] * y[i]; return s; }, 200);
  const [c, tc] = time(() => fhe.dot(X, Y), 10); rows.push(['dot (enc.enc)', tc, tp, fhe.decryptTotal(c) === mod(p)]); }
{ const out = new Int32Array(n);
  const [, tp] = time(() => { for (let i = 0; i < n; i++) out[i] = x[i] + y[i]; return out; }, 200);
  const [c, tc] = time(() => fhe.add(X, Y), 10); const d = fhe.decrypt(c); let ok = true; for (let i = 0; i < n; i++) if (d[i] !== mod(x[i] + y[i])) { ok = false; break; }
  rows.push(['add (elementwise)', tc, tp, ok]); }
console.log(`n = ${n}; encrypt ${tenc.toFixed(0)} ms per vector (client side)`);
for (const [name, tc, tp, ok] of rows)
  console.log(`${name.padEnd(20)} encrypted ${tc.toFixed(2).padStart(8)} ms   plain JS ${tp.toFixed(3).padStart(7)} ms   ${(tc / tp).toFixed(1).padStart(6)}x   correct=${ok}`);
