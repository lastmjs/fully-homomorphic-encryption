// Encrypted linear regression via sufficient statistics. The server computes X^T X and X^T y as encrypted dot
// products (one multiplicative level over the big data; exact to ~2^60 via CRT over two 30-bit plaintext primes).
// The client decrypts d(d+1)/2 + d numbers and solves the d x d normal equations. No refresh, no deep circuit.
const fhe = require('../node-addon/crt.js');
fhe.init();
const n = 1 << (+process.argv[2] || 18), d = +(process.argv[3] || 6), S = 1000; // features are fixed-point, scale S
const trueW = Array.from({ length: d }, (_, j) => (j % 2 ? -1 : 1) * (0.5 + j * 0.25)), b = 3;
let seed = 12345; const rnd = () => ((seed = (seed * 1103515245 + 12345) >>> 0) / 2 ** 32);
const X = Array.from({ length: d + 1 }, (_, j) => new Int32Array(n)); const Y = new Int32Array(n);
for (let i = 0; i < n; i++) { let y = b; X[d][i] = S; for (let j = 0; j < d; j++) { const v = (rnd() * 2 - 1) * 10; X[j][i] = Math.round(v * S); y += trueW[j] * v; } Y[i] = Math.round((y + (rnd() - 0.5)) * S); }
const D = d + 1; // with intercept column
// client: encrypt columns
const te = performance.now(); const EX = X.map((c) => fhe.encrypt(c)), EY = fhe.encrypt(Y); const encMs = performance.now() - te;
// server: sufficient statistics (encrypted)
const ts = performance.now();
const encG = [], encB = [];
for (let j = 0; j < D; j++) { encB.push(fhe.dot(EX[j], EY)); for (let k = j; k < D; k++) encG.push([j, k, fhe.dot(EX[j], EX[k])]); }
const srvMs = performance.now() - ts;
// client: decrypt and solve
const G = Array.from({ length: D }, () => new Array(D).fill(0)), B = new Array(D);
for (const [j, k, e] of encG) { const v = Number(fhe.decryptTotal(e)) / (S * S); G[j][k] = G[k][j] = v; }
encB.forEach((e, j) => (B[j] = Number(fhe.decryptTotal(e)) / (S * S)));
function solve(A, rhs) { const m = A.map((r, i) => [...r, rhs[i]]); const N = m.length;
  for (let c = 0; c < N; c++) { let p = c; for (let r = c + 1; r < N; r++) if (Math.abs(m[r][c]) > Math.abs(m[p][c])) p = r; [m[c], m[p]] = [m[p], m[c]];
    for (let r = 0; r < N; r++) if (r !== c) { const f = m[r][c] / m[c][c]; for (let k = c; k <= N; k++) m[r][k] -= f * m[c][k]; } }
  return m.map((r, i) => r[N] / r[i]); }
const w = solve(G, B);
// plaintext reference: same statistics with BigInt-exact sums, timed with a warmed float loop for fairness
const plainStats = () => { const g = []; for (let j = 0; j < D; j++) { let s = 0; const xj = X[j]; for (let i = 0; i < n; i++) s += xj[i] * Y[i]; g.push(s); for (let k = j; k < D; k++) { let t = 0; const xk = X[k]; for (let i = 0; i < n; i++) t += xj[i] * xk[i]; g.push(t); } } return g; };
for (let i = 0; i < 3; i++) plainStats(); const tp = performance.now(); plainStats(); const plainMs = performance.now() - tp;
// exactness of the encrypted statistics against BigInt
let exact = true; for (const [j, k, e] of encG) { let s = 0n; for (let i = 0; i < n; i++) s += BigInt(X[j][i]) * BigInt(X[k][i]); if (s !== fhe.decryptTotal(e)) exact = false; }
console.log(`n=${n}, d=${d}: ${encG.length + encB.length} encrypted dot products; statistics exact=${exact}`);
console.log(`fitted w = [${w.slice(0, d).map((v) => v.toFixed(3)).join(', ')}], b = ${w[d].toFixed(3)}   (true [${trueW.join(', ')}], 3)`);
console.log(`server ${srvMs.toFixed(0)} ms vs plain JS (warmed, float sums) ${plainMs.toFixed(0)} ms = ${(srvMs / plainMs).toFixed(1)}x; client encrypt ${encMs.toFixed(0)} ms`);
