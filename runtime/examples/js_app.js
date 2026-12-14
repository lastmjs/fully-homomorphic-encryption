// A whole encrypted app in a few lines: ordinary JS compiled once, run on a keyless server (examples/server.js).
//   node examples/server.js &      FHE_URL=http://127.0.0.1:8080 node examples/js_app.js
// MASKED=1: masks go up ahead of time (prepare); the run itself then uploads a few bits per value.
// PACKED=1 ROWS=1: a small run goes up as one ciphertext (the server rotates the inputs apart).
const path = require('path');
const { compileJS } = require(path.join(__dirname, '../node-addon/jsfront.js'));
const { SegClient } = require(path.join(__dirname, '../node-addon/segmented.js'));

function premium(age, income, claims) {             // a toy insurance premium: tiers, caps, a surcharge
  const base = age < 25 ? 120 : age < 60 ? 80 : 150;
  const discount = income > 2000 ? 10 : 0;
  const surcharge = Math.min(claims * 15, 60);
  return base - discount + surcharge;
}
(async () => {
  const app = compileJS(premium, { inputs: { age: [16, 99], income: [0, 3000], claims: [0, 9] } });
  const masked = !!process.env.MASKED, packed = !!process.env.PACKED, keyHolder = new SegClient(app, { masked, packed });
  const remote = await keyHolder.connect(process.env.FHE_URL || 'http://127.0.0.1:8080', { headers: process.env.FHE_TOKEN ? { authorization: `Bearer ${process.env.FHE_TOKEN}` } : {} });
  const n = +(process.env.ROWS || 16384), age = Int32Array.from({ length: n }, (_, i) => 16 + (i % 84)), income = Int32Array.from({ length: n }, (_, i) => (i * 13) % 3001), claims = Int32Array.from({ length: n }, (_, i) => (i * 7) % 10);
  if (masked) { const p0 = Date.now(); await remote.prepare(n); console.log(`offline masks uploaded in ${Date.now() - p0} ms`); }
  const t0 = Date.now(); const out = await remote.run([age, income, claims]); const ms = Date.now() - t0;
  let bad = 0; for (let i = 0; i < n; i++) if (out[i] !== premium(age[i], income[i], claims[i])) bad++;
  console.log(`premium for ${n} people: ${app.segments.length} segment(s), exact=${bad === 0}, ${ms} ms${masked ? ' (masked)' : ''}${packed ? ' (packed)' : ''} (server never saw a key or a value)`);
  if (bad) { console.log('FAIL js_app'); process.exitCode = 1; }
  await remote.close();
})().catch((e) => { console.log('FAIL', e.message); process.exitCode = 1; });
