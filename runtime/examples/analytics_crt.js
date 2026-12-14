// Encrypted analytics with a ≈ 2^60 plaintext space (CRT over two 30-bit primes). Same statistics as
// analytics.js, but realistic value ranges: totals reach ~1e11+, recovered exactly as BigInt.
const fhe = require('../node-addon/crt.js');
fhe.init();
const n = 1 << (+process.argv[2] || 20);
const xs = new Int32Array(n), ys = new Int32Array(n);
for (let i = 0; i < n; i++) { xs[i] = (i * 7919) % 1000; ys[i] = (3 * xs[i] + ((i * 104729) % 101) - 50) % 3001; }
const X = fhe.encrypt(xs), Y = fhe.encrypt(ys);
const t0 = performance.now();
const enc = [fhe.sum(X), fhe.sum(Y), fhe.dot(X, X), fhe.dot(X, Y), fhe.dot(Y, Y)];
const tServer = performance.now() - t0;
const tot = enc.map(fhe.decryptTotal);
let px = 0n, py = 0n, pxx = 0n, pxy = 0n, pyy = 0n;
{ let a = 0, b = 0, c = 0, d = 0, e = 0; for (let i = 0; i < n; i++) { a += xs[i]; b += ys[i]; c += xs[i] * xs[i]; d += xs[i] * ys[i]; e += ys[i] * ys[i]; }
  [px, py, pxx, pxy, pyy] = [a, b, c, d, e].map(BigInt); } // < 2^53, exact in doubles
const names = ['Sx', 'Sy', 'Sxx', 'Sxy', 'Syy'], ref = [px, py, pxx, pxy, pyy];
for (let i = 0; i < 5; i++) console.log(`${names[i].padEnd(4)} encrypted ${String(tot[i]).padStart(16)}   plain ${String(ref[i]).padStart(16)}   ${tot[i] === ref[i] ? 'match' : 'MISMATCH'}`);
const N = Number, mx = N(tot[0]) / n, my = N(tot[1]) / n, vx = N(tot[2]) / n - mx * mx, cxy = N(tot[3]) / n - mx * my;
console.log(`slope ${(cxy / vx).toFixed(6)}, intercept ${(my - (cxy / vx) * mx).toFixed(6)}; n = ${n}; server ${tServer.toFixed(1)} ms for 5 reductions x 2 CRT channels`);
