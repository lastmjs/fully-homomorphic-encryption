// lMatrix: plaintext small-integer matrix times encrypted columns, exact against JS; mixed inputs refused.
const n = require('../node-addon/fhe31.node'); let fails = 0; const check = (ok, what) => { console.log(`${ok ? 'ok' : 'FAIL'} ${what}`); if (!ok) fails++; };
(async () => { const R = 16384, d = 13, k = 7; const cl = n.lContext(3), sv = n.lContext(3, true);
  const X = Array.from({ length: d }, (_, f) => Int32Array.from({ length: R }, (_, i) => ((i * (f + 3) + f) % 21) - 10));
  const W = Int32Array.from({ length: k * d }, (_, z) => (z * 37 % 61) - 30); W[5] = 0; W[2 * d + 3] = -900; // sums stay below t/2
  const cx = X.map((x) => n.lDeserialize(sv, n.lSerialize(n.lEncrypt(cl, x))));
  const Y = await n.lMatrixAsync(sv, cx, W, k); let bad = 0;
  Y.forEach((y, r) => { const v = n.lDecrypt(cl, y, R); for (let i = 0; i < R; i++) { let s = 0; for (let f = 0; f < d; f++) s += W[r * d + f] * X[f][i]; if (v[i] !== s) bad++; } });
  check(bad === 0 && Y.length === k, `${k}x${d} matrix exact on ${R} encrypted rows (negative and zero weights)`);
  const ys = n.lMatrix(sv, cx, W, k); check(n.lDecrypt(cl, ys[3], 4).join() === n.lDecrypt(cl, Y[3], 4).join(), 'sync and async agree');
  let threw = false; try { n.lMatrix(sv, [cx[0], n.lModSwitch(sv, cx[1])], Int32Array.of(1, 1), 1); } catch { threw = true; } check(threw, 'inputs at different levels refused');
  threw = false; try { n.lMatrix(sv, cx.slice(0, 2), Int32Array.of(1 << 29, 1), 1); } catch { threw = true; } check(threw, 'weights too large refused');
  process.exit(fails ? 1 : 0); })();
