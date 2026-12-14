// Unattended server-side inference with leveled BGV: a 2-layer network (8 -> 8 -> 4, square activation)
// over 16384 inputs at once (one input per slot). The server holds only the evaluation key; the client
// encrypts the features once and decrypts the scores. Checked exactly against plain JS.
const path = require('path');
const n = require(path.join(__dirname, '../node-addon/fhe31.node'));
const S = 16384, IN = 8, HID = 8, OUT = 4, L = 4; // levels: dot_plain, square, dot_plain (+1 spare)
// integer weights small enough that every value stays inside t = 65537 (centered): |x| <= 3, |w| <= 2
const rnd = (seed => () => (seed = (seed * 1103515245 + 12345) >>> 0) / 2 ** 32)(42);
const W1 = Array.from({length: HID}, () => Array.from({length: IN}, () => Math.floor(rnd() * 5) - 2));
const B1 = Array.from({length: HID}, () => Math.floor(rnd() * 7) - 3);
const W2 = Array.from({length: OUT}, () => Array.from({length: HID}, () => Math.floor(rnd() * 5) - 2));
const B2 = Array.from({length: OUT}, () => Math.floor(rnd() * 21) - 10);
const X = Array.from({length: IN}, () => Int32Array.from({length: S}, () => Math.floor(rnd() * 7) - 3)); // feature j of every input
// --- client ---
const cli = n.lContext(L); const evkBytes = n.lEvk(cli);
const cts = X.map(col => n.lSerialize(n.lEncrypt(cli, col)));
// --- server (no secret) ---
const srv = n.lContext(L, true); const evk = n.lLoadEvk(srv, evkBytes);
const t0 = process.hrtime.bigint();
const x = cts.map(b => n.lDeserialize(srv, b));
const full = v => new Int32Array(S).fill(v); // a weight applied to every slot (encoded without an NTT)
const P1 = W1.map(row => row.map(w => n.lEncodePlain(srv, full(w)))), P2 = W2.map(row => row.map(w => n.lEncodePlain(srv, full(w))));
const tEnc = process.hrtime.bigint();
const h = W1.map((_, i) => { const z = n.lAddPlain(srv, n.lDotPlain(srv, x, P1[i]), full(B1[i])); return n.lMul(srv, z, z, evk); });
const y = W2.map((_, k) => n.lAddPlain(srv, n.lDotPlain(srv, h, P2[k]), full(B2[k])));
const out = y.map(c => n.lSerialize(c));
const t1 = process.hrtime.bigint();
// --- client ---
const scores = out.map(b => n.lDecrypt(cli, n.lDeserialize(cli, b), S));
// --- plain reference ---
const p0 = process.hrtime.bigint(); const ref = Array.from({length: OUT}, () => new Int32Array(S));
for (let s = 0; s < S; s++) { const hh = new Array(HID);
  for (let i = 0; i < HID; i++) { let z = B1[i]; for (let j = 0; j < IN; j++) z += W1[i][j] * X[j][s]; hh[i] = z * z; }
  for (let k = 0; k < OUT; k++) { let v = B2[k]; for (let i = 0; i < HID; i++) v += W2[k][i] * hh[i]; ref[k][s] = v; } }
const p1 = process.hrtime.bigint();
let bad = 0, maxAbs = 0; for (let k = 0; k < OUT; k++) for (let s = 0; s < S; s++) { if (scores[k][s] !== ref[k][s]) bad++; maxAbs = Math.max(maxAbs, Math.abs(ref[k][s])); }
const ms = d => (Number(d) / 1e6).toFixed(1);
console.log(`${S} inferences, 8 -> 8 -> 4 with square activation, L = ${L}: exact=${bad === 0} (max |score| ${maxAbs} < t/2)`);
console.log(`server: ${ms(t1 - t0)} ms total (weights encode ${ms(tEnc - t0)} ms, network ${ms(t1 - tEnc)} ms) = ${(Number(t1 - tEnc) / S / 1e3).toFixed(2)} µs per inference; plain JS ${ms(p1 - p0)} ms`);
console.log(`ciphertexts: ${cts[0].length / 1024} KiB per input column, ${out[0].length / 1024} KiB per output; evaluation key ${(evkBytes.length / 2 ** 20).toFixed(1)} MiB`);
