// Packed small runs: every encrypted input part in one ciphertext, rotated apart on the server (hoisted key switches).
const L = require('../node-addon/leveled.js'); const { compileJS } = require('../node-addon/jsfront.js'); const { SegClient } = require('../node-addon/segmented.js');
let fails = 0; const check = (ok, what) => { console.log(`${ok ? 'ok' : 'FAIL'} ${what}`); if (!ok) fails++; };
(async () => {
  const plan = L.compileLeveled((a, x, y, w) => L.table(x, y, (p, q) => (p > q ? p * 3 : q - 1)).add(a.mul(a)).add(w.mul(a)), { onehot: { 1: [0, 5], 2: [-2, 3] }, plainInputs: [3] });
  const c = new L.LClient(plan, { packed: true }); const kd = L.decodeKeys(L.encodeKeys(plan, c.keys())); const sv = new L.LServer(kd.plan, kd.keys); const W = c.packRows();
  for (const N of [1, 7, W]) { const A = Int32Array.from({ length: N }, (_, i) => (i % 201) - 100), X = Int32Array.from({ length: N }, (_, i) => i % 6), Y = Int32Array.from({ length: N }, (_, i) => ((i * 7) % 6) - 2), P = Int32Array.from({ length: N }, (_, i) => i % 3);
    const wire = L.encodeRun(plan, await c.encryptPacked(A, X, Y, P)); const out = c.decrypt(L.decodeOut(L.encodeOut(await sv.runAsync(...L.decodeRun(wire, undefined, null, 65537)))));
    check(out.every((v, i) => v === (X[i] > Y[i] ? X[i] * 3 : Y[i] - 1) + A[i] * A[i] + P[i] * A[i]), `packed run of ${N} rows exact over the wire (${wire.length} bytes)`); }
  const o2 = c.decrypt(sv.run(await c.encryptAsync(Int32Array.of(5)), await c.encryptAsync(Int32Array.of(1), { onehot: [0, 5] }), await c.encryptAsync(Int32Array.of(3), { onehot: [-2, 3] }), Int32Array.of(2)));
  check(o2[0] === 2 + 25 + 10, 'ordinary uploads still work in a packed context (sync run)');
  let threw = false; try { await c.encryptPacked(...[W + 1, W + 1, W + 1, W + 1].map((n) => new Int32Array(n))); } catch { threw = true; } check(threw, `more than ${W} rows refused for a packed run`);
  threw = false; try { new L.LClient(L.compileLeveled((x) => x.sum(), {}), { packed: true }); } catch { threw = true; } check(threw, 'packing refused for plans with slot sums');
  function premium(age, income, claims) { const base = age < 25 ? 120 : age < 60 ? 80 : 150; const discount = income > 2000 ? 10 : 0; return base - discount + Math.min(claims * 15, 60); }
  const app = compileJS(premium, { inputs: { age: [16, 99], income: [0, 3000], claims: [0, 9] } }); const sc = new SegClient(app, { packed: true });
  const ss = app.segments.map((s, k) => { const d = L.decodeKeys(L.encodeKeys(s.plan, sc.keys(k))); return new L.LServer(d.plan, d.keys); });
  let up = 0; const r = await sc.run([Int32Array.of(30), Int32Array.of(2500), Int32Array.of(2)], async (k, enc) => { const b = L.encodeRun(app.segments[k].plan, enc); up += b.length; return L.decodeOut(L.encodeOut(await ss[k].runAsync(...L.decodeRun(b, undefined, null, 65537)))); });
  check(r[0] === premium(30, 2500, 2) && up < 1e6, `premium app, one row packed: exact, upload ${up} bytes`);
  process.exit(fails ? 1 : 0);
})().catch((e) => { console.log('FAIL', e.stack); process.exit(1); });
