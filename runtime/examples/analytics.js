// Encrypted analytics in Node.js: mean, variance, covariance and a least-squares line y = a + b x over
// encrypted columns. The server-side part only sums and dot-products ciphertexts; the key holder decrypts
// five totals and finishes with plain arithmetic. Values are small integers; totals must stay below t/2
// (t = 65537) -- here we keep them small by using a modest n and value range, and check against plain JS.
const fhe = require('../node-addon/fhe31.node');
fhe.init();

const n = 1 << (+process.argv[2] || 10);
const xs = new Int32Array(n), ys = new Int32Array(n);
for (let i = 0; i < n; i++) { xs[i] = (i * 7919) % (+process.env.XMAX || 5); ys[i] = (2 * xs[i] + ((i * 104729) % 3)) % (2 * (+process.env.XMAX || 5) - 3); } // y ~ 2x + noise, small values

// --- client: encrypt columns ---
const X = fhe.encrypt(xs), Y = fhe.encrypt(ys);

// --- server: no key needed ---
const t0 = performance.now();
const encSx = fhe.sum(X), encSy = fhe.sum(Y), encSxx = fhe.dot(X, X), encSxy = fhe.dot(X, Y), encSyy = fhe.dot(Y, Y);
const tServer = performance.now() - t0;

// --- client: decrypt five totals, finish ---
const [Sx, Sy, Sxx, Sxy, Syy] = [encSx, encSy, encSxx, encSxy, encSyy].map(fhe.decryptTotal);
const stats = (Sx, Sy, Sxx, Sxy, Syy) => {
  const mx = Sx / n, my = Sy / n, vx = Sxx / n - mx * mx, vy = Syy / n - my * my, cxy = Sxy / n - mx * my;
  const b = cxy / vx; return { meanX: mx, meanY: my, varX: vx, varY: vy, cov: cxy, slope: b, intercept: my - b * mx, corr: cxy / Math.sqrt(vx * vy) };
};
const enc = stats(Sx, Sy, Sxx, Sxy, Syy);

// --- plain JS reference ---
const t1 = performance.now();
let px = 0, py = 0, pxx = 0, pxy = 0, pyy = 0; for (let i = 0; i < n; i++) { px += xs[i]; py += ys[i]; pxx += xs[i] * xs[i]; pxy += xs[i] * ys[i]; pyy += ys[i] * ys[i]; }
const tPlain = performance.now() - t1;
const ref = stats(px, py, pxx, pxy, pyy);

const T = +(process.env.FHE_T || 65537); if (Math.max(px, py, pxx, pxy, pyy) >= T / 2) console.log('WARNING: totals exceed t/2; results wrap mod t. Use a smaller n or values.');
for (const k of Object.keys(ref)) console.log(`${k.padEnd(10)} encrypted ${enc[k].toFixed(6).padStart(12)}   plain ${ref[k].toFixed(6).padStart(12)}   ${Math.abs(enc[k] - ref[k]) < 1e-9 ? 'match' : 'MISMATCH'}`);
console.log(`n = ${n}; server time ${tServer.toFixed(2)} ms (5 encrypted reductions); plain JS ${tPlain.toFixed(3)} ms (one cold pass)`);
