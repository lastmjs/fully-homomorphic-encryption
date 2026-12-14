// The leveled compiler: JS functions run on a keyless server, checked exactly against plain JS.
const path = require('path');
const { compileLeveled, select, LClient, LServer } = require(path.join(__dirname, '../node-addon/leveled.js'));
const T = 65537, red = (v) => { let r = Number(((BigInt(v) % 65537n) + 65537n) % 65537n); return r > 32768 ? r - T : r; };
const rnd = ((seed) => () => (seed = (seed * 1103515245 + 12345) >>> 0) / 2 ** 32)(11);
const ints = (len, lo, hi) => Int32Array.from({ length: len }, () => lo + Math.floor(rnd() * (hi - lo + 1)));
function check(name, fn, inputs, ref, opts = {}) {
  const { encodeOpts, ...copts } = opts; const plan = compileLeveled(fn, copts); const cl = new LClient(plan); const sv = new LServer(plan, cl.keys());
  const plain = new Set(opts.plainInputs ?? []); const enc = inputs.map((x, i) => (plain.has(i) ? x : cl.encrypt(x, (opts.encodeOpts ?? {})[i])));
  const t0 = process.hrtime.bigint(); const res = sv.run(...enc); const ms = Number(process.hrtime.bigint() - t0) / 1e6; const out = cl.decrypt(res);
  const len = inputs[0].length; let bad = 0; for (let i = 0; i < len; i++) if (out[i] !== red(ref(i))) bad++;
  console.log(bad ? `FAIL ${name}: ${bad}/${len} wrong` : `ok ${name}`, `(L = ${plan.levels}, ${len} elements, server ${ms.toFixed(0)} ms)`);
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
// one-hot inputs: cheap logic
{ const { table } = require(path.join(__dirname, '../node-addon/leveled.js'));
  const A = ints(20000, 0, 7), B = ints(20000, 0, 7);
  const f = (a, b) => (a > b ? (a - b) * (a - b) : -3 * b + a * b);
  for (const via of ['direct', 'json']) {
    let plan = compileLeveled((a, b) => table(a, b, f), { onehot: { 0: [0, 7], 1: [0, 7] } });
    if (via === 'json') plan = require(path.join(__dirname, '../node-addon/leveled.js')).fromJSON(JSON.parse(JSON.stringify(plan.toJSON())));
    const cl = new LClient(plan), sv = new LServer(plan, cl.keys()); const ea = cl.encrypt(A, { onehot: [0, 7] }), eb = cl.encrypt(B, { onehot: [0, 7] });
    const t0 = process.hrtime.bigint(); const res = sv.run(ea, eb); const ms = Number(process.hrtime.bigint() - t0) / 1e6; const out = cl.decrypt(res);
    let bad = 0; for (let i = 0; i < A.length; i++) if (out[i] !== f(A[i], B[i])) bad++;
    console.log(bad ? `FAIL one-hot table (${via}) ${bad}` : `ok one-hot binary table (${via})`, `(L = ${plan.levels}, 20000 elements, server ${ms.toFixed(0)} ms)`); }
  // unary maps (no product), arithmetic on one-hot values, mixing with ordinary inputs
  const X = ints(10000, -4, 4), Y = ints(10000, -50, 50);
  check('one-hot map + arithmetic', (x, y) => x.map((v) => v * v * v - v).add(y.mul(x)).sub(x.map((v) => v > 0)), [X, Y],
    (i) => X[i] ** 3 - X[i] + Y[i] * X[i] - (X[i] > 0 ? 1 : 0), { onehot: { 0: [-4, 4] }, encodeOpts: { 0: { onehot: [-4, 4] } } });
  refuse('one-hot value outside domain', () => new LClient(compileLeveled((x) => x.map((v) => v), { onehot: { 0: [0, 3] } })).encrypt([5], { onehot: [0, 3] }));
  refuse('table of non-one-hot', () => compileLeveled((x, y) => table(x, y, (a, b) => a)));
}
// composition: 24-bit comparison from 3-bit digits (one-hot), digit compare -> lexicographic merge tree
{ const L_ = require(path.join(__dirname, '../node-addon/leveled.js'));
  const D = 8, len = 5000; const A = Int32Array.from({ length: len }, () => Math.floor(rnd() * 2 ** 24)), B = Int32Array.from(A, (a, i) => (i % 3 === 0 ? a : Math.floor(rnd() * 2 ** 24)));
  const digits = (X, d) => Int32Array.from(X, (x) => (x >> (3 * d)) & 7);
  const fn = (...ds) => { let c = Array.from({ length: D }, (_, d) => L_.table(ds[d], ds[D + d], (x, y) => Math.sign(x - y), [-1, 1])); // digit d (least significant first)
    while (c.length > 1) { const nx = []; for (let i = 0; i < c.length; i += 2) nx.push(i + 1 < c.length ? L_.table(c[i + 1], c[i], (hi, lo) => (hi !== 0 ? hi : lo), [-1, 1]) : c[i]); c = nx; }
    return c[0].map((v) => v); };
  const oh = Object.fromEntries(Array.from({ length: 2 * D }, (_, i) => [i, [0, 7]]));
  const plan = L_.compileLeveled(fn, { onehot: oh, arity: 2 * D }); const cl = new L_.LClient(plan), sv = new L_.LServer(plan, cl.keys());
  const enc = [...Array.from({ length: D }, (_, d) => cl.encrypt(digits(A, d), { onehot: [0, 7] })), ...Array.from({ length: D }, (_, d) => cl.encrypt(digits(B, d), { onehot: [0, 7] }))];
  const t0 = process.hrtime.bigint(); const res = sv.run(...enc); const ms = Number(process.hrtime.bigint() - t0) / 1e6; const out = cl.decrypt(res);
  let bad = 0; for (let i = 0; i < len; i++) if (out[i] !== Math.sign(A[i] - B[i])) bad++;
  console.log(bad ? `FAIL 24-bit compare ${bad}` : 'ok 24-bit encrypted comparison from one-hot digits', `(L = ${plan.levels}, ${len} elements, server ${ms.toFixed(0)} ms)`);
  // one-hot map output feeding a table
  const X = ints(3000, 0, 7), Y = ints(3000, 0, 7);
  check('map to one-hot, then table', (x, y) => L_.table(x.map((v) => v % 3, [0, 2]), y, (p, q) => p * 10 + q), [X, Y], (i) => (X[i] % 3) * 10 + Y[i],
    { onehot: { 0: [0, 7], 1: [0, 7] }, encodeOpts: { 0: { onehot: [0, 7] }, 1: { onehot: [0, 7] } } });
  refuse('one-hot output domain too small', () => L_.compileLeveled((x, y) => L_.table(x, y, (a, b) => a + b, [0, 3]), { onehot: { 0: [0, 7], 1: [0, 7] } }));
}
// runAsync gives the same result as run (concurrent evaluation on the libuv pool)
(async () => { const L_ = require(path.join(__dirname, '../node-addon/leveled.js'));
  const A = ints(20000, -6, 6), B = ints(20000, -6, 6);
  const progs = [['compare + select + sum', (a, b) => { const d = a.sub(b); return L_.select(d.lut(-12, 12, (x) => x > 0), a.mul(b), d).add(a.sum()); }, {}, [A, B], {}],
    ['one-hot tables', (x, y) => L_.table(L_.table(x, y, (p, q) => Math.sign(p - q), [-1, 1]), y, (s, q) => s * q), { onehot: { 0: [-6, 6], 1: [-6, 6] } }, [A, B], { onehot: [-6, 6] }]];
  for (const [name, fn, opts, ins, eo] of progs) { const plan = L_.compileLeveled(fn, opts); const cl = new L_.LClient(plan), sv = new L_.LServer(plan, cl.keys());
    const enc = ins.map((x) => cl.encrypt(x, opts.onehot ? eo : undefined)); const r1 = cl.decrypt(sv.run(...enc)), r2 = cl.decrypt(await sv.runAsync(...enc));
    console.log(r1.every((v, i) => v === r2[i]) ? `ok runAsync matches run (${name})` : `FAIL runAsync differs (${name})`); }
  const plan = L_.compileLeveled((x) => x.mul(x)); const cl = new L_.LClient(plan), sv = new L_.LServer(plan, cl.keys());
  try { await sv.runAsync({ length: 3, blocks: [Buffer.from('junk')] }); console.log('FAIL runAsync accepted junk'); } catch (e) { console.log('ok runAsync rejects junk:', e.message.slice(0, 50)); }
})();
// fused plaintext dots and plaintext-array add/sub: an MLP written as ordinary code
(async () => { const L_ = require(path.join(__dirname, '../node-addon/leveled.js'));
  const len = 20000, IN = 6, H = 5; const X = Array.from({ length: IN }, () => ints(len, -3, 3)), W = Array.from({ length: H * IN }, () => ints(len, -2, 2)), Bv = ints(len, -9, 9);
  const fn = (...a) => { const xs = a.slice(0, IN), ws = a.slice(IN, IN + H * IN), b = a[IN + H * IN];
    const hs = Array.from({ length: H }, (_, h) => { let z = xs[0].mul(ws[h * IN]); for (let j = 1; j < IN; j++) z = z.add(xs[j].mul(ws[h * IN + j])); z = z.add(b); return z.square(); });
    return hs.reduce((p, q) => p.add(q)).sub(b); };
  const plainInputs = Array.from({ length: H * IN + 1 }, (_, i) => IN + i);
  const plan = L_.compileLeveled(fn, { arity: IN + H * IN + 1, plainInputs }); const fused = plan.order.filter((s) => s.op === 'dotp').length;
  const plan2 = L_.fromJSON(JSON.parse(JSON.stringify(plan.toJSON()))); const fused2 = plan2.order.filter((s) => s.op === 'dotp').length;
  const cl = new L_.LClient(plan), sv = new L_.LServer(plan2, cl.keys()); const enc = X.map((x) => cl.encrypt(x));
  const ins = [...enc, ...W, Bv]; const t0 = process.hrtime.bigint(); const out = cl.decrypt(await sv.runAsync(...ins)); const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  let bad = 0; for (let i = 0; i < len; i++) { let tot = 0; for (let h = 0; h < H; h++) { let z = Bv[i]; for (let j = 0; j < IN; j++) z += X[j][i] * W[h * IN + j][i]; tot += z * z; } if (out[i] !== tot - Bv[i]) bad++; }
  console.log(bad || fused !== H || fused2 !== H ? `FAIL fused MLP bad=${bad} fused=${fused}/${fused2}` : `ok MLP as ordinary code: ${fused} fused plaintext dots (also after JSON), plaintext bias add/sub (L = ${plan.levels}, ${len} elements, server ${ms.toFixed(0)} ms)`);
  const P = ints(50, -5, 5), Q = ints(50, -5, 5);
  check('plain - enc and enc - plain', (x, p) => p.sub(x).add(x.sub(p).mul(3)), [P, Q], (i) => Q[i] - P[i] + 3 * (P[i] - Q[i]), { plainInputs: [1] });
})();
// scalar-weight network as ordinary code: add trees of x.mul(k) fuse into one lin_comb per unit
(async () => { const L_ = require(path.join(__dirname, '../node-addon/leveled.js'));
  const len = 16384, IN = 8, H = 8, O = 4; let sd = 5; const r = () => (sd = (sd * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
  const W1 = Array.from({ length: H }, () => Array.from({ length: IN }, () => Math.floor(r() * 5) - 2)), B1 = Array.from({ length: H }, () => Math.floor(r() * 7) - 3);
  const W2 = Array.from({ length: O }, () => Array.from({ length: H }, () => Math.floor(r() * 5) - 2)), B2 = Array.from({ length: O }, () => Math.floor(r() * 21) - 10);
  const X = Array.from({ length: IN }, () => ints(len, -3, 3));
  const net = (...x) => { const h = W1.map((row, i) => { let z = x[0].mul(row[0]); for (let j = 1; j < IN; j++) z = z.add(x[j].mul(row[j])); return z.add(B1[i]).square(); });
    return W2.map((row, k) => { let y = h[0].mul(row[0]); for (let i = 1; i < H; i++) y = y.add(h[i].mul(row[i])); return y.add(B2[k]); }); };
  { const plan = L_.compileLeveled((...x) => net(...x), { arity: IN }); const nl = plan.order.filter((s) => s.op === 'lcomb').length;
    const cl = new L_.LClient(plan), sv = new L_.LServer(L_.fromJSON(JSON.parse(JSON.stringify(plan.toJSON()))), cl.keys()); const enc = X.map((x) => cl.encrypt(x));
    await sv.runAsync(...enc); const t0 = process.hrtime.bigint(); const outs = cl.decrypt(L_.decodeOut(L_.encodeOut(await sv.runAsync(...enc)))); const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    const outs2 = cl.decrypt(sv.run(...enc)); let bad = 0;
    for (let k = 0; k < O; k++) for (let i = 0; i < len; i++) { let y = B2[k]; for (let h = 0; h < H; h++) { let z = B1[h]; for (let j = 0; j < IN; j++) z += W1[h][j] * X[j][i]; y += W2[k][h] * z * z; } if (outs[k][i] !== y || outs2[k][i] !== y) bad++; }
    console.log(bad ? `FAIL multi-output network ${bad}` : `ok multi-output network (${O} outputs, ${nl} fused lin_combs, L = ${plan.levels}): server ${ms.toFixed(1)} ms for 16384 inferences`); }
  for (let k = 0; k < 1; k++) { const plan = L_.compileLeveled((...x) => net(...x)[k], { arity: IN }); const nl = plan.order.filter((s) => s.op === 'lcomb').length;
    const cl = new L_.LClient(plan), sv = new L_.LServer(L_.fromJSON(JSON.parse(JSON.stringify(plan.toJSON()))), cl.keys()); const enc = X.map((x) => cl.encrypt(x));
    await sv.runAsync(...enc); const t0 = process.hrtime.bigint(); const out = cl.decrypt(await sv.runAsync(...enc)); const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    let bad = 0; for (let i = 0; i < len; i++) { let y = B2[k]; for (let h = 0; h < H; h++) { let z = B1[h]; for (let j = 0; j < IN; j++) z += W1[h][j] * X[j][i]; y += W2[k][h] * z * z; } if (out[i] !== y) bad++; }
    if (k === 0 || bad) console.log(bad ? `FAIL scalar-weight network output ${k}: ${bad}` : `ok scalar-weight network as ordinary code: ${nl} fused lin_combs, L = ${plan.levels}, server ${ms.toFixed(1)} ms per output (16384 inputs)`); }
})();
// c0 folded into a combination dirties the padding: a later sum must still be exact
{ const L_ = require(path.join(__dirname, '../node-addon/leveled.js')); const X = ints(1000, -5, 5), Y = ints(1000, -5, 5);
  check('fused combination + constant, then sum (padding masked)', (x, y) => x.mul(3).add(y.mul(-2)).add(7).sum(), [X, Y], () => { let t = 0; for (let i = 0; i < 1000; i++) t += 3 * X[i] - 2 * Y[i] + 7; return t; }); }
