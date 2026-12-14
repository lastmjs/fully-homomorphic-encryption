// The leveled compiler: JS functions run on a keyless server, checked exactly against plain JS.
const path = require('path');
const { compileLeveled, select, LClient, LServer } = require(path.join(__dirname, '../node-addon/leveled.js'));
const T = 65537, red = (v) => { let r = Number(((BigInt(v) % 65537n) + 65537n) % 65537n); return r > 32768 ? r - T : r; };
const rnd = ((seed) => () => (seed = (seed * 1103515245 + 12345) >>> 0) / 2 ** 32)(11);
const ints = (len, lo, hi) => Int32Array.from({ length: len }, () => lo + Math.floor(rnd() * (hi - lo + 1)));
function check(name, fn, inputs, ref, opts = {}) {
  const plan = compileLeveled(fn, opts); const cl = new LClient(plan); const sv = new LServer(plan, cl.keys());
  const plain = new Set(opts.plainInputs ?? []); const enc = inputs.map((x, i) => (plain.has(i) ? x : cl.encrypt(x)));
  const t0 = process.hrtime.bigint(); const out = cl.decrypt(sv.run(...enc)); const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  const len = inputs[0].length; let bad = 0; for (let i = 0; i < len; i++) if (out[i] !== red(ref(i))) bad++;
  console.log(bad ? `FAIL ${name}: ${bad}/${len} wrong` : `ok ${name}`, `(L = ${plan.levels}, ${len} elements, ${ms.toFixed(0)} ms)`);
}
const refuse = (name, f) => { try { f(); console.log(`FAIL ${name} accepted`); } catch (e) { console.log(`ok ${name} refused: ${e.message.slice(0, 60)}`); } };
{ const A = ints(20000, 0, 7), B = ints(20000, 0, 7);
  check('compare + select (2 blocks)', (a, b) => select(a.sub(b).lut(-7, 7, (v) => v > 0), a.sub(b), b.mul(3)), [A, B], (i) => (A[i] > B[i] ? A[i] - B[i] : 3 * B[i])); }
{ const X = ints(5000, -20, 20);
  check('polynomial 3x^3 - 2x + 7', (x) => x.mul(x).mul(x).mul(3).sub(x.mul(2)).add(7), [X], (i) => 3 * X[i] ** 3 - 2 * X[i] + 7); }
{ const X = ints(30000, -5, 5); let tot = 0; for (const v of X) tot += v * v;
  check('sum of squares, then x - total (padding masked? no: clean)', (x) => x.square().sum().sub(x), [X], (i) => tot - X[i]); }
{ const X = ints(30000, -3, 3); let tot = 0; for (const v of X) tot += v + 4;
  check('sum after add-constant (padding masked)', (x) => x.add(4).sum(), [X], () => tot); }
{ const X = ints(16384, -3, 3); let tot = 0; for (const v of X) tot += Math.max(v, 0);
  check('relu then sum (full block)', (x) => x.lut(-3, 3, (v) => Math.max(v, 0)).sum(), [X], () => tot); }
{ const X = ints(10000, -50, 50), W = ints(10000, -100, 100);
  check('plaintext weights x * w + x^2', (x, w) => x.mul(w).add(x.square()), [X, W], (i) => X[i] * W[i] + X[i] * X[i], { plainInputs: [1] }); }
{ const X = ints(4000, -2, 2);
  check('x^8 by squaring', (x) => x.square().square().square(), [X], (i) => X[i] ** 8); }
refuse('too deep', () => compileLeveled((x) => { let y = x; for (let i = 0; i < 13; i++) y = y.square(); return y; }));
refuse('plaintext only', () => compileLeveled((p, q) => p.add(q), { plainInputs: [0, 1] }));
refuse('sum of a total', () => compileLeveled((x) => x.sum().sum()));
refuse('lut f returns non-integer', () => compileLeveled((x) => x.lut(0, 3, (v) => v / 2)));
