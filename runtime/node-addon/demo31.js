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
{ const out = new Int32Array(n);
  const [, tp] = time(() => { for (let i = 0; i < n; i++) out[i] = x[i] * y[i]; return out; }, 200);
  const [c, tc] = time(() => fhe.mul(X, Y), 5); const d = fhe.decrypt(c); let ok = true; for (let i = 0; i < n; i++) if (d[i] !== mod(x[i] * y[i])) { ok = false; break; }
  rows.push(['mul (elementwise)', tc, tp, ok]); }
{ const out = new Int32Array(n); const a = new Int32Array(n).fill(3), b = new Int32Array(n).fill(7);
  const [, tp] = time(() => { for (let i = 0; i < n; i++) out[i] = a[i] * x[i] + b[i]; return out; }, 200);
  const [c, tc] = time(() => fhe.addPlain(fhe.mulPlain(X, a), b), 3); const d = fhe.decrypt(c); let ok = true; for (let i = 0; i < n; i++) if (d[i] !== mod(3 * x[i] + 7)) { ok = false; break; }
  rows.push(['affine a*x+b (plain a,b)', tc, tp, ok]); }
{ const out = new Int32Array(n); const a = Int32Array.from({ length: n }, (_, i) => (i % 5) + 1), b = Int32Array.from({ length: n }, (_, i) => i % 9);
  const A = fhe.encodePlain(a), B = fhe.encodePlain(b); // encoded once, reused (encoding not timed; the plain loop reuses a, b too)
  const [, tp] = time(() => { for (let i = 0; i < n; i++) out[i] = a[i] * x[i] + b[i]; return out; }, 200);
  const [c, tc] = time(() => fhe.addPlain(fhe.mulPlain(X, A), B), 5); const d = fhe.decrypt(c); let ok = true; for (let i = 0; i < n; i++) if (d[i] !== mod(a[i] * x[i] + b[i])) { ok = false; break; }
  rows.push(['affine a*x+b (pre-encoded a,b)', tc, tp, ok]); }
{ const out = new Int32Array(n);
  const [, tp] = time(() => { for (let i = 0; i < n; i++) out[i] = 3 * x[i] + 7; return out; }, 200);
  const [c, tc] = time(() => fhe.addScalar(fhe.mulScalar(X, 3), 7), 5); const d = fhe.decrypt(c); let ok = true; for (let i = 0; i < n; i++) if (d[i] !== mod(3 * x[i] + 7)) { ok = false; break; }
  rows.push(['affine 3*x+7 (scalars)', tc, tp, ok]); }
{ const out = new Int32Array(n);
  const [, tp] = time(() => { for (let i = 0; i < n; i++) out[i] = 3 * x[i] + 7; return out; }, 200);
  const [c, tc] = time(() => fhe.affine(X, 3, 7), 5); const d = fhe.decrypt(c); let ok = true; for (let i = 0; i < n; i++) if (d[i] !== mod(3 * x[i] + 7)) { ok = false; break; }
  rows.push(['affine 3*x+7 (fused)', tc, tp, ok]); }
console.log(`n = ${n}; encrypt ${tenc.toFixed(0)} ms per vector (client side)`);
for (const [name, tc, tp, ok] of rows)
  console.log(`${name.padEnd(20)} encrypted ${tc.toFixed(2).padStart(8)} ms   plain JS ${tp.toFixed(3).padStart(7)} ms   ${(tc / tp).toFixed(1).padStart(6)}x   correct=${ok}`);
