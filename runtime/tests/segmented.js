// Programs deeper than one leveled plan: segmented with client refreshes, checked exactly (mod t, centered).
const path = require('path');
const { compileSegmented, SegClient } = require(path.join(__dirname, '../node-addon/segmented.js'));
const { LServer, table, select } = require(path.join(__dirname, '../node-addon/leveled.js'));
const T = 65537, ctr = (v) => { const r = ((v % T) + T) % T; return r > T / 2 ? r - T : r; };
let sd = 11; const rnd = () => (sd = (sd * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
const ints = (n, lo, hi) => Int32Array.from({ length: n }, () => lo + Math.floor(rnd() * (hi - lo + 1)));
const mulT = (a, b) => Number((BigInt(a) * BigInt(b)) % BigInt(T));
let fails = 0;
async function check(name, fn, opts, ins, ref) {
  const prog = compileSegmented(fn, opts); const cl = new SegClient(prog);
  const servers = prog.segments.map((s, k) => new LServer(s.plan, cl.keys(k)));
  const t0 = Date.now(); const out = await cl.run(ins, (k, enc) => servers[k].runAsync(...enc)); const ms = Date.now() - t0;
  const outs = prog.multi ? out : [out]; let bad = 0; outs.forEach((o, j) => { for (let i = 0; i < o.length; i++) if (o[i] !== ctr(ref(i, j))) bad++; });
  if (bad) fails++;
  console.log(`${bad ? 'FAIL' : 'ok'} ${name}: ${prog.segments.length} segments (L = ${prog.segments.map((s) => s.plan.levels).join(', ')}), ${cl.stats.refreshed} refreshes, ${ms} ms${bad ? `, ${bad} wrong` : ''}`); }
(async () => {
  const X = ints(20000, -9, 9);
  // depth 2 * 8 = 16 > 12: x <- x^2 + i, eight times
  await check('x <- x^2 + i, 8 times (depth 8, cut at 6)', (x) => { for (let i = 0; i < 8; i++) x = x.mul(x).add(i); return x; }, { maxDepth: 6 }, [X],
    (i) => { let v = X[i]; for (let k = 0; k < 8; k++) v = (mulT(v, v) + k) % T; return v; });
  // repeated nonlinear steps: clamp(3x - 1) to [-8, 8] five times via lut
  const clamp = (v) => Math.max(-8, Math.min(8, v));
  await check('clamp(3x - 1) via lut, 5 times', (x) => { for (let i = 0; i < 5; i++) x = x.mul(3).add(-1).lut(-28, 28, clamp); return x; }, { maxDepth: 8 }, [X],
    (i) => { let v = X[i]; for (let k = 0; k < 5; k++) v = clamp(3 * v - 1); return v; });
  // one-hot chain: a running "max" over 6 digits using one-hot tables (one-hot values cross cuts)
  const D = Array.from({ length: 6 }, () => ints(5000, 0, 7));
  await check('running max over 6 one-hot digits', (...d) => { let m = d[0]; for (let i = 1; i < 6; i++) m = table(m, d[i], (a, b) => Math.max(a, b), [0, 7]); return m.map((v) => v * 10); },
    { onehot: Object.fromEntries(D.map((_, i) => [i, [0, 7]])), maxDepth: 2, arity: 6 }, D, (i) => 10 * Math.max(...D.map((d) => d[i])));
  // a total crossing a cut, multi-output
  const Y = ints(3000, -5, 5);
  await check('normalize: (x - mean-ish) squared, twice, 2 outputs', (x) => { const s = x.sum(); let v = x.mul(3000).sub(s); v = v.mul(v); const w = v.mul(v).add(1); return [w.mul(w), v]; }, { maxDepth: 4 }, [Y],
    (i, j) => { const s = Y.reduce((a, b) => a + b, 0); const v = mulT(ctr(3000 * Y[i] - s), ctr(3000 * Y[i] - s)); const w = (mulT(v, v) + 1) % T; return j === 0 ? mulT(w, w) : v; });
  // a single-segment program still works
  const Z = ints(20000, -9, 9);
  await check('shallow (1 segment)', (x, y) => select(x.sub(y).lut(-18, 18, (v) => v > 0), x, y), { maxDepth: 12 }, [X, Z], (i) => Math.max(X[i], Z[i]));
})().catch((e) => { console.log('FAIL', e.message); process.exit(1); }).then(() => { if (fails) process.exitCode = 1; });
