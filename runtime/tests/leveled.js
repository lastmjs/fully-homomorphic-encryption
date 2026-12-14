// Leveled BGV through the addon: client encrypts, a keyless server context evaluates with the evaluation
// key only (relinearize + mod switch per product), the client decrypts. Checks exactness, deep chains,
// level alignment, key export, and refusals.
const path = require('path');
const n = require(path.join(__dirname, '../node-addon/fhe31.node'));
const L = 6, S = 16384;
const cli = n.lContext(L), srv = n.lContext(L, true);
const evk = n.lLoadEvk(srv, n.lEvk(cli));
const m = Int32Array.from({length: S}, (_, i) => (i % 7) - 3);
const up = c => n.lDeserialize(srv, n.lSerialize(c));
const x = up(n.lEncrypt(cli, m));
const T = 65537, red = v => { let r = Number(((BigInt(v) % 65537n) + 65537n) % 65537n); return r > 32768 ? r - T : r; };
const check = (name, ct, f) => { const out = n.lDecrypt(cli, n.lDeserialize(cli, n.lSerialize(ct)), S); let bad = 0;
  for (let i = 0; i < S; i++) if (out[i] !== red(f(BigInt(m[i])))) bad++; console.log(bad ? `FAIL ${name}: ${bad} wrong` : `ok ${name}`, n.lInfo(ct)); };
// x^16 by four squarings (level 6 -> 2)
let p = x; for (let k = 0; k < 4; k++) p = n.lMul(srv, p, p, evk); check('x^16', p, v => v ** 16n);
// x^16 * x (x is switched down automatically) + x^2 (different level and message factor)
const x2 = n.lMul(srv, x, x, evk);
check('x^17 + x^2', n.lAdd(srv, n.lMul(srv, p, x, evk), x2), v => v ** 17n + v * v);
function refuse_(name, f) { try { f(); console.log(`FAIL ${name} accepted`); } catch { console.log(`ok ${name} refused`); } }
// lazy relinearization: 8-term dot with one relin
{ const ms = Array.from({length: 16}, (_, r) => Int32Array.from({length: S}, (_, i) => ((i * (r + 2)) % 9) - 4));
  const cs = ms.map(v => up(n.lEncrypt(cli, v))); const d = n.lDot(srv, cs.slice(0, 8), cs.slice(8), evk);
  const out = n.lDecrypt(cli, d, S); let bad = 0; for (let i = 0; i < S; i++) { let w = 0; for (let r = 0; r < 8; r++) w += ms[r][i] * ms[8 + r][i]; if (out[i] !== w) bad++; }
  console.log(bad ? `FAIL lDot ${bad}` : 'ok lDot', n.lInfo(d));
  const t0 = process.hrtime.bigint(); for (let k = 0; k < 5; k++) n.lDot(srv, cs.slice(0, 8), cs.slice(8), evk);
  console.log(`lDot 8 terms at L=${L}: ${(Number(process.hrtime.bigint() - t0) / 5 / S).toFixed(0)} ns/slot`);
  refuse_('lDot length mismatch', () => n.lDot(srv, cs.slice(0, 2), cs.slice(0, 3), evk)); }
// plaintext weights: matrix row x encrypted vector, then + bias, then a ciphertext square on the server
{ const xs = Array.from({length: 8}, (_, r) => Int32Array.from({length: S}, (_, i) => ((i + r) % 11) - 5));
  const ws = Array.from({length: 8}, (_, r) => Int32Array.from({length: S}, (_, i) => ((i * 7 + r * 3) % 401) - 200));
  const bias = Int32Array.from({length: S}, (_, i) => (i % 50) - 25);
  const cx = xs.map(v => up(n.lEncrypt(cli, v))), pw = ws.map(w => n.lEncodePlain(srv, w));
  const t0 = process.hrtime.bigint(); const h = n.lAddPlain(srv, n.lDotPlain(srv, cx, pw), bias); const dt = Number(process.hrtime.bigint() - t0) / S;
  const sq = n.lMul(srv, h, h, evk); const o1 = n.lDecrypt(cli, h, S), o2 = n.lDecrypt(cli, sq, S); let bad = 0;
  for (let i = 0; i < S; i++) { let w = bias[i]; for (let r = 0; r < 8; r++) w += xs[r][i] * ws[r][i]; if (o1[i] !== red(w) || o2[i] !== red(BigInt(w) * BigInt(w))) bad++; }
  console.log(bad ? `FAIL plaintext dot ${bad}` : 'ok lDotPlain + lAddPlain + square', n.lInfo(sq), `${dt.toFixed(0)} ns/slot for the 8-term row`);
  const m1 = n.lMulPlain(srv, cx[0], pw[0]); const o = n.lDecrypt(cli, m1, 4); console.log(o[0] === xs[0][0] * ws[0][0] ? 'ok lMulPlain' : 'FAIL lMulPlain'); }
// server-side total: every slot := sum of all slots (Galois keys)
{ const gk = n.lLoadGaloisKeys(srv, n.lGaloisKeys(cli)); const t0 = process.hrtime.bigint(); const tot = n.lSumSlots(srv, x2, gk);
  const dt = Number(process.hrtime.bigint() - t0) / 1e6; const o = n.lDecrypt(cli, tot, S); let want = 0; for (let i = 0; i < S; i++) want += m[i] * m[i];
  console.log(o.every(v => v === red(want)) ? 'ok lSumSlots' : 'FAIL lSumSlots', `${dt.toFixed(1)} ms`); }
// key export round trip
const k2 = n.lContext(n.lExportKey(cli)); const o = n.lDecrypt(k2, x2, 3); console.log(o[0] === m[0] * m[0] ? 'ok key export' : 'FAIL key export');
const refuse = (name, f) => { try { f(); console.log(`FAIL ${name} accepted`); } catch { console.log(`ok ${name} refused`); } };
refuse('keyless decrypt', () => n.lDecrypt(srv, x, 1));
refuse('keyless evk', () => n.lEvk(srv));
refuse('mul at level 1', () => n.lMul(srv, n.lMul(srv, p, p, evk), x, evk));
refuse('bad bytes', () => n.lDeserialize(srv, Buffer.alloc(100)));
refuse('wrong type', () => n.lMul(srv, {}, x, evk));
refuse('levels 1', () => n.lContext(1));
const t0 = process.hrtime.bigint(); for (let k = 0; k < 10; k++) n.lMul(srv, x, x, evk);
console.log(`lMul at L=${L}: ${(Number(process.hrtime.bigint() - t0) / 10 / S).toFixed(0)} ns/slot`);
