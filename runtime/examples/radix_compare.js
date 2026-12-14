const L = require(require('path').join(__dirname, '../node-addon/leveled.js'));
const S = 16384, C = 2000;
let sd = 5; const rnd = () => (sd = (sd * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
(async () => {
  // radix: x in [0, 4095] as 3 one-hot hex digits; min(x, C)
  const X = Int32Array.from({ length: S }, () => Math.floor(rnd() * 4096));
  const D = [0, 1, 2].map((k) => X.map((v) => (v >> (4 * k)) & 15));
  const cd = [0, 1, 2].map((k) => (C >> (4 * k)) & 15);
  const fr = (d0, d1, d2) => { const d = [d0, d1, d2];
    const gt = d.map((v, k) => v.map((u) => +(u > cd[k]))), eq = d.map((v, k) => v.map((u) => +(u === cd[k])));
    const g = gt[2].add(eq[2].mul(gt[1].add(eq[1].mul(gt[0]))));  // x > C
    const x = d0.map((u) => u).add(d1.map((u) => 16 * u)).add(d2.map((u) => 256 * u));
    return x.sub(g.mul(x.add(-C))); };                                    // gt ? C : x
  const pr = L.compileLeveled(fr, { arity: 3, onehot: { 0: [0, 15], 1: [0, 15], 2: [0, 15] } });
  const cr = new L.LClient(pr), sr = new L.LServer(pr, cr.keys());
  const er = D.map((d) => cr.encrypt(d, { onehot: [0, 15] }));
  await sr.runAsync(...er); let t0 = Date.now(); const out = cr.decrypt(await sr.runAsync(...er)); const tr = Date.now() - t0;
  let bad = 0; for (let i = 0; i < S; i++) if (out[i] !== Math.min(X[i], C)) bad++;
  console.log(`radix one-hot (3 hex digits, x in [0,4095]): L=${pr.levels}, ${tr} ms per ${S}, bad ${bad}, upload ${er.length} x 16 ciphertexts`);
  // single LUT: x in [0, 1024], min(x, 500)
  const Y = Int32Array.from({ length: S }, () => Math.floor(rnd() * 1025));
  const pl = L.compileLeveled((y) => y.lut(0, 1024, (v) => Math.min(v, 500)), { arity: 1 });
  const cl = new L.LClient(pl), sl = new L.LServer(pl, cl.keys()); const el = cl.encrypt(Y);
  await sl.runAsync(el); t0 = Date.now(); const o2 = cl.decrypt(await sl.runAsync(el)); const tl = Date.now() - t0;
  bad = 0; for (let i = 0; i < S; i++) if (o2[i] !== Math.min(Y[i], 500)) bad++;
  console.log(`single LUT (x in [0,1024]): L=${pl.levels}, ${tl} ms per ${S}, bad ${bad}`);
  const tj = Date.now(); let acc = 0; for (let r = 0; r < 1000; r++) for (let i = 0; i < S; i++) acc += Math.min(X[i], C); console.log(`plain JS: ${((Date.now() - tj) / 1000).toFixed(3)} ms per ${S}`, acc > 0);
})();
