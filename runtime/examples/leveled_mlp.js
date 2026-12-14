// Unattended server-side inference with leveled BGV: a 2-layer network (8 -> 8 -> 4, square activation)
// over 16384 inputs at once (one input per slot). The server holds only the evaluation key; the client
// encrypts the features once and decrypts the scores. Checked exactly against plain JS. The server encodes the
// weights once (model load) and runs the independent products concurrently on the libuv pool (UV_THREADPOOL_SIZE);
// the comparison is against a warmed single-threaded JS loop on the same machine.

const n = require(require('path').join(__dirname, '../node-addon/fhe31.node'));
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

const full = v => new Int32Array(S).fill(v);
const P1 = W1.map(row => row.map(w => n.lEncodePlain(srv, full(w)))), P2 = W2.map(row => row.map(w => n.lEncodePlain(srv, full(w)))); // model load
const BB1 = B1.map(full), BB2 = B2.map(full);
async function serve() {
  const x = await Promise.all(cts.map(b => n.lDeserializeAsync(srv, b)));
  const h = await Promise.all(W1.map(async (_, i) => { const z = n.lAddPlain(srv, await n.lDotPlainAsync(srv, x, P1[i]), BB1[i]); return n.lMulAsync(srv, z, z, evk); }));
  const y = await Promise.all(W2.map(async (_, k) => n.lAddPlain(srv, await n.lDotPlainAsync(srv, h, P2[k]), BB2[k])));
  return y.map(c => n.lSerialize(c)); }
function plain() { const ref = Array.from({length: OUT}, () => new Int32Array(S));
  for (let s = 0; s < S; s++) { const hh = new Array(HID);
    for (let i = 0; i < HID; i++) { let z = B1[i]; for (let j = 0; j < IN; j++) z += W1[i][j] * X[j][s]; hh[i] = z * z; }
    for (let k = 0; k < OUT; k++) { let v = B2[k]; for (let i = 0; i < HID; i++) v += W2[k][i] * hh[i]; ref[k][s] = v; } } return ref; }
(async () => {
  await serve(); let best = 1e9, out; for (let r = 0; r < 5; r++) { const t = process.hrtime.bigint(); out = await serve(); best = Math.min(best, Number(process.hrtime.bigint() - t) / 1e6); }
  for (let r = 0; r < 30; r++) plain(); let pb = 1e9, ref; for (let r = 0; r < 10; r++) { const t = process.hrtime.bigint(); ref = plain(); pb = Math.min(pb, Number(process.hrtime.bigint() - t) / 1e6); }
  const scores = out.map(b => n.lDecrypt(cli, n.lDeserialize(cli, b), S)); let bad = 0; for (let k = 0; k < OUT; k++) for (let s = 0; s < S; s++) if (scores[k][s] !== ref[k][s]) bad++;
  console.log(`${S} inferences, 8 -> 8 -> 4, square activation, L = ${L}: exact=${bad === 0}; encrypted ${best.toFixed(1)} ms (${(best * 1e3 / S).toFixed(2)} µs per inference, ${process.env.UV_THREADPOOL_SIZE || 4} pool threads), warmed plain JS ${pb.toFixed(2)} ms -> ${(best / pb).toFixed(1)}x`);
  if (bad) process.exitCode = 1; })();
