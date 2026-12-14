// Client for server.js: encrypts locally, sends seeded ciphertexts, decrypts the answer.
// Usage: FHE_URL=http://host:8080 node client.js [log2 n]
const fhe = require('../node-addon/fhe31.node');
fhe.init();
const url = new URL(process.env.FHE_URL || 'http://127.0.0.1:8080');
const AUTH = process.env.FHE_TOKEN ? { authorization: `Bearer ${process.env.FHE_TOKEN}` } : {};
async function call(path, a, b) {
  const head = Buffer.alloc(4); head.writeUInt32LE(a.length);
  const r = await fetch(new URL(path, url), { method: 'POST', body: Buffer.concat(b ? [head, a, b] : [head, a]), headers: AUTH });
  if (!r.ok) throw new Error(`${r.status} ${await r.text()}`); return Buffer.from(await r.arrayBuffer());
}
(async () => {
  const n = 1 << (+process.argv[2] || 16); const x = new Int32Array(n), y = new Int32Array(n);
  for (let i = 0; i < n; i++) { x[i] = (i * 7) % 20; y[i] = (i * 3) % 11; }
  const X = fhe.serializeSeeded(fhe.encrypt(x)), Y = fhe.serializeSeeded(fhe.encrypt(y));
  const t = performance.now(); const d = fhe.decryptTotal(fhe.deserialize(await call('/dot', X, Y))); const ms = performance.now() - t;
  let p = 0; for (let i = 0; i < n; i++) p += x[i] * y[i]; const T = 65537; let c = ((p % T) + T) % T; if (c > T / 2) c -= T;
  console.log(`dot over ${n} encrypted elements: ${d} (plain ${c}) ${d === c ? 'match' : 'MISMATCH'}; ${ms.toFixed(1)} ms round trip`);
})().catch((e) => { console.error(e.message); process.exit(1); });
