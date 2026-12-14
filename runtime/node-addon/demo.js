// Encrypted vs plain JavaScript on the same workloads. Values are small integers mod 65537.
const fhe = require('./fhe.node');
const t0 = performance.now();
const info = fhe.init(+process.argv[3] || 2);
console.log(`init: ring ${info.ringDim}, ${info.slots} slots, keygen ${(performance.now() - t0).toFixed(0)} ms`);

const n = 1 << (+process.argv[2] || 18);
const x = new Int32Array(n), y = new Int32Array(n);
for (let i = 0; i < n; i++) { x[i] = (i * 7) % 100; y[i] = (i * 13) % 50; }
const mod = (v) => { const t = 65537; let r = v % t; if (r > t / 2) r -= t; if (r < -t / 2) r += t; return r; };

function time(f, reps = 3) { f(); const s = performance.now(); let r; for (let i = 0; i < reps; i++) r = f(); return [r, (performance.now() - s) / reps]; }

const X = fhe.encrypt(x), Y = fhe.encrypt(y);
const rows = [];
{ // sum
  const [p, tp] = time(() => { let s = 0; for (let i = 0; i < n; i++) s += x[i]; return s; }, 50);
  const [c, tc] = time(() => fhe.sum(X));
  rows.push(['sum', tc, tp, fhe.decrypt(c)[0] === mod(p)]);
}
{ // dot (encrypted . encrypted, lazy relin)
  const [p, tp] = time(() => { let s = 0; for (let i = 0; i < n; i++) s += x[i] * y[i]; return s; }, 50);
  const [c, tc] = time(() => fhe.dot(X, Y));
  rows.push(['dot (enc.enc)', tc, tp, fhe.decrypt(c)[0] === mod(p)]);
}
{ // elementwise add
  const out = new Int32Array(n);
  const [, tp] = time(() => { for (let i = 0; i < n; i++) out[i] = x[i] + y[i]; return out; }, 50);
  const [c, tc] = time(() => fhe.add(X, Y));
  const d = fhe.decrypt(c); let ok = true; for (let i = 0; i < n; i++) if (d[i] !== mod(x[i] + y[i])) { ok = false; break; }
  rows.push(['add (elementwise)', tc, tp, ok]);
}
{ // elementwise multiply
  const out = new Int32Array(n);
  const [, tp] = time(() => { for (let i = 0; i < n; i++) out[i] = x[i] * y[i]; return out; }, 50);
  const [c, tc] = time(() => fhe.mul(X, Y), 1);
  const d = fhe.decrypt(c); let ok = true; for (let i = 0; i < n; i++) if (d[i] !== mod(x[i] * y[i])) { ok = false; break; }
  rows.push(['mul (elementwise)', tc, tp, ok]);
}
console.log(`n = ${n}`);
for (const [name, tc, tp, ok] of rows)
  console.log(`${name.padEnd(20)} encrypted ${tc.toFixed(2).padStart(9)} ms   plain JS ${tp.toFixed(3).padStart(7)} ms   ${(tc / tp).toFixed(0).padStart(6)}x   correct=${ok}`);
