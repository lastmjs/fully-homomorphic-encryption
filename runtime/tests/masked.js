// Masked uploads: offline Enc(r) / Enc(one-hot r), online s = x - r (a few bits per value). Exactness, wire round trip,
// one use per mask, and the segmented client's prepare/run.
const L = require('../node-addon/leveled.js'); const { compileJS } = require('../node-addon/jsfront.js'); const { SegClient } = require('../node-addon/segmented.js');
let fails = 0; const check = (ok, what) => { console.log(`${ok ? 'ok' : 'FAIL'} ${what}`); if (!ok) fails++; };
(async () => {
  const N = 20000; // two blocks
  const plan = L.compileLeveled((a, x, y) => L.table(x, y, (p, q) => (p > q ? p * 3 : q - 1)).add(a.mul(a)), { onehot: { 1: [0, 5], 2: [-2, 3] } });
  const c = new L.LClient(plan, { masked: true }); const kd = L.decodeKeys(L.encodeKeys(plan, c.keys())); const sv = new L.LServer(kd.plan, kd.keys);
  const A = Int32Array.from({ length: N }, (_, i) => (i % 201) - 100), X = Int32Array.from({ length: N }, (_, i) => i % 6), Y = Int32Array.from({ length: N }, (_, i) => ((i * 7) % 6) - 2);
  const want = (i) => (X[i] > Y[i] ? X[i] * 3 : Y[i] - 1) + A[i] * A[i];
  const ms = [await c.mask(N), await c.mask(N, { onehot: [0, 5] }), await c.mask(N, { onehot: [-2, 3] })];
  for (const m of ms) sv.storeMask(L.decodeMask(L.encodeMask(m.offline)));
  const ins = [c.maskedInput(A, ms[0].secret), c.maskedInput(X, ms[1].secret), c.maskedInput(Y, ms[2].secret)];
  const wire = L.encodeRun(plan, ins); check(wire.length < N * 3, `online upload ${wire.length} bytes for ${N} rows x 3 inputs`);
  const out = c.decrypt(await sv.runAsync(...L.decodeRun(wire, undefined, null, plan.t ?? 65537))); let bad = 0; for (let i = 0; i < N; i++) if (out[i] !== want(i)) bad++;
  check(bad === 0, 'masked run exact (plain + two one-hot inputs, two blocks)');
  let threw = false; try { await sv.runAsync(...ins); } catch { threw = true; } check(threw, 'server refuses a used mask');
  threw = false; try { c.maskedInput(A, ms[0].secret); } catch { threw = true; } check(threw, 'client refuses to reuse a mask');
  threw = false; try { sv.storeMask(ms[0].offline); } catch { threw = true; } check(threw, 'server refuses a mask id seen before');
  // blinded values look uniform: s for a constant input spreads over every residue
  const m2 = await c.mask(4000, { onehot: [0, 3] }); const s2 = c.maskedInput(new Int32Array(4000).fill(2), m2.secret).s; const h = [0, 0, 0, 0]; for (const v of s2) h[v]++;
  check(h.every((k) => k > 850 && k < 1150), `blinded one-hot values uniform (${h})`);
  const o2 = c.decrypt(await sv.runAsync(await c.encryptAsync(A), await c.encryptAsync(X, { onehot: [0, 5] }), await c.encryptAsync(Y, { onehot: [-2, 3] })));
  check(o2.every((v, i) => v === want(i)), 'ordinary uploads still work in a masked context');
  // segmented app: prepare once per run, then only bits go up
  function premium(age, income, claims) { const base = age < 25 ? 120 : age < 60 ? 80 : 150; const discount = income > 2000 ? 10 : 0; return base - discount + Math.min(claims * 15, 60); }
  const app = compileJS(premium, { inputs: { age: [16, 99], income: [0, 3000], claims: [0, 9] } }); const n = 3000;
  const cols = [[16, 99], [0, 3000], [0, 9]].map(([lo, hi], j) => Int32Array.from({ length: n }, (_, i) => lo + ((i * (7 + j * 6)) % (hi - lo + 1))));
  const sc = new SegClient(app, { masked: true }); const ss = app.segments.map((s, k) => { const d = L.decodeKeys(L.encodeKeys(s.plan, sc.keys(k))); return new L.LServer(d.plan, d.keys); });
  for (const { segment, offline } of await sc.prepare(n)) ss[segment].storeMask(L.decodeMask(L.encodeMask(offline)));
  let up = 0; const r = await sc.run(cols, async (k, enc) => { const b = L.encodeRun(app.segments[k].plan, enc); up += b.length; return ss[k].runAsync(...L.decodeRun(b, undefined, null, app.segments[k].plan.t ?? 65537)); });
  check(r.every((v, i) => v === premium(cols[0][i], cols[1][i], cols[2][i])) && up < 20000, `premium app masked: exact, online upload ${up} bytes for ${n} rows`);
  const r2 = await sc.run(cols, async (k, enc) => ss[k].runAsync(...enc)); // masks used up: falls back to ordinary uploads
  check(r2.every((v, i) => v === r[i]), 'second run without masks falls back to ordinary uploads');
  { // regression: shifted one-hot inputs, a plaintext product and a ciphertext product meet in one sum at a low level
    // (inputs used to arrive with factor 1/q, and aligning the sum's terms overflowed the noise)
    const plan = L.compileLeveled((a, x, y, w) => L.table(x, y, (p, q) => (p > q ? p * 3 : q - 1)).add(a.mul(a)).add(w.mul(a)), { onehot: { 1: [0, 5], 2: [-2, 3] }, plainInputs: [3] });
    const c = new L.LClient(plan, { masked: true }), s = new L.LServer(plan, c.keys()), N = 300;
    const A = Int32Array.from({ length: N }, (_, i) => (i % 181) - 90), X = Int32Array.from({ length: N }, (_, i) => i % 6), Y = Int32Array.from({ length: N }, (_, i) => ((i * 5) % 6) - 2), P = Int32Array.from({ length: N }, (_, i) => (i % 7) - 3);
    const ins = []; for (const [v, o] of [[A, null], [X, [0, 5]], [Y, [-2, 3]]]) { const m = await c.mask(N, o ? { onehot: o } : {}); s.storeMask(m.offline); ins.push(c.maskedInput(v, m.secret)); }
    const out = c.decrypt(await s.runAsync(...ins, P)); check(out.every((v, i) => v === (X[i] > Y[i] ? X[i] * 3 : Y[i] - 1) + A[i] * A[i] + P[i] * A[i]), 'masked: table + plaintext product + product at 2 levels exact'); }
  process.exit(fails ? 1 : 0);
})();
