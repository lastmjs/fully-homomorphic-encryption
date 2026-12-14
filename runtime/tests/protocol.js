// Regression: refresh-protocol races and column misuse (run against a live server at FHE_URL).
const { Client, EncryptedArray } = require('../node-addon/index.js'); const { compile } = require('../node-addon/trace.js');
const url = process.env.FHE_URL; const c = new Client();
const check = (ok, msg) => { if (!ok) process.exitCode = 1; console.log(ok ? 'ok  ' : 'FAIL', msg); };
const u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v); return b; };
const post = async (p, body) => { const r = await fetch(url + p, { method: 'POST', body }); return { status: r.status, buf: Buffer.from(await r.arrayBuffer()) }; };
const runBody = (prog, ins, extra = {}) => { const j = Buffer.from(JSON.stringify({ ...prog.toJSON(), ...extra })); return Buffer.concat([u32(j.length), j, ...ins.flatMap((b) => [u32(b.length), b])]); };
(async () => {
  const X = c.encrypt(Int32Array.from({ length: 100 }, (_, i) => i));
  const prog = compile((x) => { let p = x; for (let k = 0; k < 3; k++) p = p.mul(p); return p; }, { refresh: true });
  let r = await post('/run', runBody(prog, [X.toBytes()])); const id = r.buf.subarray(1, 17).toString('hex');
  const fresh = c.refresh(Object.assign(EncryptedArray.fromBytes(r.buf.subarray(17), false), { length: 100 })).toBytes();
  const [a, b] = await Promise.all([post('/continue/' + id, fresh), post('/continue/' + id, fresh)]);
  check([a.status, b.status].sort().join(',') === '200,410', 'duplicate /continue: one 200, one 410');
  // mismatched length on continue -> 400 on that request (not a hang)
  r = await post('/run', runBody(prog, [X.toBytes()])); const id2 = r.buf.subarray(1, 17).toString('hex');
  const t0 = Date.now(); const bad = await post('/continue/' + id2, c.encrypt([1, 2, 3]).toBytes()); check(bad.status === 400 && Date.now() - t0 < 5000, 'wrong-shape /continue answered 400 without hanging');
  // stored column on a plain input index -> rejected
  const p2 = compile((x, w) => x.mul(w), { plainInputs: [1] });
  const s3 = await post('/run', runBody(p2, [X.toBytes()], { columns: { 1: 'age' } })); check(s3.status === 400, 'stored column on a plaintext input rejected');
  const s4 = await post('/run', runBody(compile((x) => x.sum()), [], { columns: { 0: 'nosuch' } })); check(s4.status === 400 && !s4.buf.toString().includes('/'), 'missing column: 400, no path leaked');
})();
