// Upload encrypted columns once (the client keeps only its key), then run queries against the stored columns.
// Usage: FHE_URL=http://host:8080 node store_client.js [log2 n]
const { Client, EncryptedArray, EncryptedScalar } = require('../node-addon/index.js');
const { compile } = require('../node-addon/trace.js');
const url = new URL(process.env.FHE_URL || 'http://127.0.0.1:8080');
const AUTH = process.env.FHE_TOKEN ? { authorization: `Bearer ${process.env.FHE_TOKEN}` } : {};
const client = new Client();
const req = async (method, p, body) => { const r = await fetch(new URL(p, url), { method, body, headers: AUTH }); if (!r.ok) throw new Error(`${r.status} ${await r.text()}`); return Buffer.from(await r.arrayBuffer()); };
const u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v); return b; };
async function query(prog, columns) { // all inputs come from the store
  const json = Buffer.from(JSON.stringify({ ...prog.toJSON(), columns }));
  const resp = await req('POST', '/run', Buffer.concat([u32(json.length), json]));
  if (resp[0] !== 0) throw new Error('unexpected refresh request');
  return client.decrypt(new EncryptedScalar(EncryptedArray.fromBytes(resp.subarray(1), false).handle));
}
(async () => {
  const n = 1 << (+process.argv[2] || 16), T = 65537, c = (v) => { let r = ((v % T) + T) % T; return r > T / 2 ? r - T : r; };
  const age = Int32Array.from({ length: n }, (_, i) => 18 + (i * 7) % 60), spend = Int32Array.from({ length: n }, (_, i) => (i * 13) % 200);
  const t0 = performance.now();
  await req('PUT', '/col/age', client.encrypt(age).toBytes()); await req('PUT', '/col/spend', client.encrypt(spend).toBytes());
  const up = performance.now() - t0;
  // later (the client no longer needs the plaintext): queries over the stored encrypted columns
  const t1 = performance.now();
  const total = await query(compile((s) => s.sum()), { 0: 'spend' });
  const cross = await query(compile((a, s) => a.dot(s)), { 0: 'age', 1: 'spend' });
  const sq = await query(compile((s) => s.dot(s)), { 0: 'spend' });
  const q = performance.now() - t1;
  let ps = 0, pc = 0, pq = 0; for (let i = 0; i < n; i++) { ps += spend[i]; pc += age[i] * spend[i]; pq += spend[i] * spend[i]; }
  console.log(`n=${n}: uploaded 2 columns in ${up.toFixed(0)} ms; 3 queries on stored data in ${q.toFixed(0)} ms`);
  await req('DELETE', '/col/spend'); let gone = false; try { await query(compile((s) => s.sum()), { 0: 'spend' }); } catch { gone = true; }
  if (!gone) console.log('MISMATCH: deleted column still queryable');
  console.log(`sum ${total} (plain ${c(ps)}), age.spend ${cross} (plain ${c(pc)}), spend.spend ${sq} (plain ${c(pq)}) ${total === c(ps) && cross === c(pc) && sq === c(pq) ? 'all match' : 'MISMATCH'}`);
})().catch((e) => { console.error(e.message); process.exit(1); });
