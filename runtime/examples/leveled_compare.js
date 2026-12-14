// Data-dependent logic on an unattended server (leveled BGV, no client round trip): for 16384 encrypted
// pairs (a, b) of small integers, compute
//     out = a > b ? a - b : 3 * b      (comparison, branch-free select, arithmetic)
// via lookup tables on d = a - b in [-7, 7]. Checked exactly against plain JS.
const path = require('path');
const n = require(path.join(__dirname, '../node-addon/fhe31.node'));
const S = 16384, L = 7; // sub (0) + 14-degree table (5) + select product (1) + 1 to decrypt
const rnd = (seed => () => (seed = (seed * 1103515245 + 12345) >>> 0) / 2 ** 32)(7);
const A = Int32Array.from({length: S}, () => Math.floor(rnd() * 8)), B = Int32Array.from({length: S}, () => Math.floor(rnd() * 8));
const cli = n.lContext(L), evkBytes = n.lEvk(cli), ca = n.lSerialize(n.lEncrypt(cli, A)), cb = n.lSerialize(n.lEncrypt(cli, B));
// --- server: evaluation key only ---
const srv = n.lContext(L, true), evk = n.lLoadEvk(srv, evkBytes);
const t0 = process.hrtime.bigint();
const a = n.lDeserialize(srv, ca), b = n.lDeserialize(srv, cb);
const d = n.lSub(srv, a, b);                                                 // [-7, 7]
const gt = n.lLut(srv, d, -7, Int32Array.from({length: 15}, (_, i) => (i - 7 > 0) ? 1 : 0), evk); // a > b
const thenV = d, elseV = n.lMulScalar(srv, b, 3);
const out = n.lAdd(srv, n.lMul(srv, gt, n.lSub(srv, thenV, elseV), evk), elseV); // gt ? then : else
const res = n.lSerialize(out);
const t1 = process.hrtime.bigint();
// --- client ---
const got = n.lDecrypt(cli, n.lDeserialize(cli, res), S);
let bad = 0; for (let i = 0; i < S; i++) if (got[i] !== (A[i] > B[i] ? A[i] - B[i] : 3 * B[i])) bad++;
console.log(`${S} encrypted (a > b ? a - b : 3b): exact=${bad === 0}, server ${(Number(t1 - t0) / 1e6).toFixed(1)} ms = ${(Number(t1 - t0) / S / 1e3).toFixed(2)} µs per element, levels left ${n.lInfo(out).level}`);
