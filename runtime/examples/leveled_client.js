// Client for the leveled routes of server.js: compile a JS function, upload the plan and evaluation keys once,
// then run it on encrypted arrays; the server holds no secret and never calls back.
// Usage: FHE_URL=http://127.0.0.1:8080 node leveled_client.js
const path = require('path');
const L = require(path.join(__dirname, '../node-addon/leveled.js'));
const URL_ = process.env.FHE_URL || 'http://127.0.0.1:8080';
const auth = process.env.FHE_TOKEN ? { authorization: `Bearer ${process.env.FHE_TOKEN}` } : {};
async function post(p, body) { const r = await fetch(URL_ + p, { method: 'POST', body, headers: auth }); const b = Buffer.from(await r.arrayBuffer()); if (!r.ok) throw new Error(`${p}: ${r.status} ${b}`); return b; }
(async () => {
  // a > b ? (a - b)^2 : -b, then the total of those, subtracted from each element
  const plan = L.compileLeveled((a, b) => { const d = a.sub(b); const v = L.select(d.lut(-7, 7, (x) => x > 0), d.square(), b.neg()); return v.sub(v.sum()); });
  const client = new L.LClient(plan);
  const id = (await post('/leveled/keys', L.encodeKeys(plan, client.keys()))).toString();
  const len = 25000; const A = Int32Array.from({ length: len }, (_, i) => (i * 5) % 8), B = Int32Array.from({ length: len }, (_, i) => (i * 3) % 8);
  const t0 = Date.now(); const out = client.decrypt(L.decodeOut(await post(`/leveled/run/${id}`, L.encodeRun(plan, [client.encrypt(A), client.encrypt(B)])))); const ms = Date.now() - t0;
  const v = Array.from(A, (a, i) => (a > B[i] ? (a - B[i]) ** 2 : -B[i])); const tot = v.reduce((x, y) => x + y, 0);
  const T = 65537, red = (x) => { let r = ((x % T) + T) % T; return r > T / 2 ? r - T : r; };
  let bad = 0; for (let i = 0; i < len; i++) if (out[i] !== red(v[i] - tot)) bad++;
  console.log(`leveled over HTTP: ${len} elements, L = ${plan.levels}, exact=${bad === 0}, round trip ${ms} ms (server never saw a key)`);
  // stored one-hot columns: upload once, run a different query against them
  { const plan2 = L.compileLeveled((a, b) => L.table(a, b, (x, y) => (x * y) % 5), { onehot: { 0: [0, 7], 1: [0, 7] } }); const c2 = new L.LClient(plan2);
    const id2 = (await post('/leveled/keys', L.encodeKeys(plan2, c2.keys()))).toString(); const X = Int32Array.from(A, (v) => v), Y = Int32Array.from(B, (v) => v);
    const put = async (name, x) => { const r = await fetch(URL_ + `/leveled/col/${name}`, { method: 'PUT', body: L.encodeInput(x), headers: auth }); if (r.status !== 204) throw new Error(`PUT ${name}: ${r.status} ${await r.text()}`); };
    await put('oh_x', c2.encrypt(X, { onehot: [0, 7] }));
    const t1 = Date.now(); const out2 = c2.decrypt(L.decodeOut(await post(`/leveled/run/${id2}`, L.encodeRun(plan2, [{ stored: 'oh_x' }, c2.encrypt(Y, { onehot: [0, 7] })])))); const ms2 = Date.now() - t1;
    let bad2 = 0; for (let i = 0; i < len; i++) if (out2[i] !== (X[i] * Y[i]) % 5) bad2++;
    console.log(`stored one-hot column + fresh one-hot input: exact=${bad2 === 0}, ${ms2} ms`);
    const r3 = await fetch(URL_ + '/leveled/col/oh_x', { method: 'DELETE', headers: auth }); console.log(r3.status === 204 ? 'ok stored column deleted' : 'FAIL delete');
    const r4 = await fetch(URL_ + `/leveled/run/${id2}`, { method: 'POST', body: L.encodeRun(plan2, [{ stored: 'oh_x' }, { stored: 'oh_x' }]), headers: auth }); console.log(r4.status === 400 ? 'ok missing column refused' : 'FAIL missing column'); }
  // a program deeper than one plan: segments, each its own key session; the client refreshes between them
  { const { compileSegmented, SegClient } = require(path.join(__dirname, '../node-addon/segmented.js'));
    const prog = compileSegmented((x) => { for (let i = 0; i < 4; i++) x = x.mul(3).add(-1).lut(-28, 28, (v) => Math.max(-8, Math.min(8, v))); return x; }, { maxDepth: 8 });
    const sc = new SegClient(prog); const ids = [];
    for (let k = 0; k < prog.segments.length; k++) ids.push((await post('/leveled/keys', L.encodeKeys(prog.segments[k].plan, sc.keys(k)))).toString());
    const Xs = Int32Array.from({ length: 20000 }, (_, i) => (i % 19) - 9);
    const t2 = Date.now(); const out3 = await sc.run([Xs], async (k, enc) => L.decodeOut(await post(`/leveled/run/${ids[k]}`, L.encodeRun(prog.segments[k].plan, enc)))); const ms3 = Date.now() - t2;
    let bad3 = 0; for (let i = 0; i < Xs.length; i++) { let v = Xs[i]; for (let k = 0; k < 4; k++) v = Math.max(-8, Math.min(8, 3 * v - 1)); if (out3[i] !== v) bad3++; }
    console.log(`segmented over HTTP: ${prog.segments.length} segments, ${sc.stats.refreshed} client refreshes, exact=${bad3 === 0}, ${ms3} ms`); if (bad3) console.log('FAIL segmented'); }
  // ordinary JavaScript compiled (digit inputs, case split) and run over HTTP with async client encryption
  { const { compileJS } = require(path.join(__dirname, '../node-addon/jsfront.js')); const { SegClient } = require(path.join(__dirname, '../node-addon/segmented.js'));
    const score = (age, income) => { const risk = age > 60 ? 3 : age > 40 ? 2 : 1; return Math.min(income * risk, 4500); };
    const prog = compileJS(score, { inputs: { age: { digits: [0, 99] }, income: { digits: [0, 3000] } } });
    const sc = new SegClient(prog); const ids = [];
    for (let k = 0; k < prog.segments.length; k++) ids.push((await post('/leveled/keys', L.encodeKeys(prog.segments[k].plan, sc.keys(k)))).toString());
    const age = Int32Array.from({ length: 16384 }, (_, i) => i % 100), inc = Int32Array.from({ length: 16384 }, (_, i) => (i * 7) % 3001);
    const t3 = Date.now(); const out4 = await sc.run([age, inc], async (k, enc) => L.decodeOut(await post(`/leveled/run/${ids[k]}`, L.encodeRun(prog.segments[k].plan, enc)))); const ms4 = Date.now() - t3;
    let bad4 = 0; for (let i = 0; i < age.length; i++) if (out4[i] !== score(age[i], inc[i])) bad4++;
    console.log(`compileJS scoring over HTTP: ${prog.segments.length} segment(s), 16384 rows, exact=${bad4 === 0}, ${ms4} ms`); if (bad4) console.log('FAIL compileJS over HTTP'); }
  // bad requests
  const r = await fetch(URL_ + '/leveled/keys', { method: 'POST', body: Buffer.from('nonsense'), headers: auth }); console.log(r.status === 400 ? 'ok bad keys refused' : 'FAIL bad keys accepted');
  const r2 = await fetch(URL_ + `/leveled/run/${'0'.repeat(32)}`, { method: 'POST', body: Buffer.alloc(4), headers: auth }); console.log(r2.status === 404 ? 'ok unknown id refused' : 'FAIL unknown id');
})().catch((e) => { console.log('FAIL', e.message); process.exit(1); });
