// Deep program over HTTP with client-aided refresh: the client traces a JS function into a plan, sends it with
// seeded encrypted inputs, refreshes whatever the server sends back, and decrypts the final result.
// Usage: FHE_URL=http://host:8080 node deep_client.js [log2 n]
const { Client, EncryptedArray } = require('../node-addon/index.js');
const { compile } = require('../node-addon/trace.js');
// (plans here assume the server runs the default build; pass { params } to compile() otherwise)
const url = new URL(process.env.FHE_URL || 'http://127.0.0.1:8080');
const AUTH = process.env.FHE_TOKEN ? { authorization: `Bearer ${process.env.FHE_TOKEN}` } : {};
const client = new Client();
const post = async (path, body) => { const r = await fetch(new URL(path, url), { method: 'POST', body, headers: AUTH }); if (!r.ok) throw new Error(`${r.status} ${await r.text()}`); return Buffer.from(await r.arrayBuffer()); };
const u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v); return b; };
async function remote(prog, inputs) {
  const json = Buffer.from(JSON.stringify(prog.toJSON()));
  let resp = await post('/run', Buffer.concat([u32(json.length), json, ...inputs.flatMap((e) => { const b = e instanceof Int32Array ? Buffer.from(e.buffer, e.byteOffset, e.byteLength) : e.toBytes(); return [u32(b.length), b]; })]));
  let rounds = 0, bytesDown = 0, bytesUp = 0;
  // Refresh only what our own plan scheduled: at most prog.refreshes times, and only vectors of the input
  // length (a malicious server could otherwise use the client as an unlimited decrypt/re-encrypt service).
  const expectedLen = inputs.find((e) => !(e instanceof Int32Array))?.length;
  while (resp[0] === 1) { // refresh request
    if (rounds >= prog.refreshes) throw new Error('server asked for more refreshes than the plan has');
    const id = resp.subarray(1, 17).toString('hex'); bytesDown += resp.length;
    const enc = EncryptedArray.fromBytes(resp.subarray(17), false);
    if (enc.length !== expectedLen) throw new Error('refresh request has an unexpected length');
    const dec = client.decrypt(enc); // throws for a ciphertext under another key or of an impossible degree
    const fresh = client.encrypt(dec).toBytes(); bytesUp += fresh.length;
    resp = await post(`/continue/${id}`, fresh); rounds++;
  }
  return { result: EncryptedArray.fromBytes(resp.subarray(1), false), rounds, bytesDown, bytesUp };
}
(async () => {
  const n = 1 << (+process.argv[2] || 14), T = 65537;
  const xs = Int32Array.from({ length: n }, (_, i) => (i * 37) % 1000), ys = Int32Array.from({ length: n }, (_, i) => (i * 11) % 500);
  // (x*y)^8 + 2x + 1: degree 17, far beyond the build's capacity of 3
  const prog = compile((x, y) => { let q = x.mul(y); for (let i = 0; i < 3; i++) q = q.mul(q); return q.add(x.affine(2, 1)); }, { refresh: true });
  const t0 = performance.now();
  const { result, rounds, bytesDown, bytesUp } = await remote(prog, [client.encrypt(xs), client.encrypt(ys)]);
  const ms = performance.now() - t0;
  result.length = n; const got = client.decrypt(result);
  let ok = true; for (let i = 0; i < n; i++) { let v = 1n; const b = BigInt(xs[i] * ys[i]); for (let k = 0; k < 8; k++) v = v * b % BigInt(T); let w = Number((v + BigInt(2 * xs[i] + 1)) % BigInt(T)); if (w > T / 2) w -= T; if (got[i] !== w) { ok = false; break; } }
  // public weights (plaintext input, never encrypted): w*x^4 + x, with refresh
  const ws = Int32Array.from({ length: n }, (_, i) => (i % 7) - 3);
  const p2 = compile((x, w) => { const x2 = x.mul(x); return x2.mul(x2).mul(w).add(x); }, { refresh: true, plainInputs: [1] });
  const r2 = await remote(p2, [client.encrypt(xs), ws]); r2.result.length = n; const g2 = client.decrypt(r2.result);
  let ok2 = true; for (let i = 0; i < n; i++) { let v = BigInt(xs[i]) ** 4n % BigInt(T) * BigInt(ws[i]) + BigInt(xs[i]); let w = Number(((v % BigInt(T)) + BigInt(T)) % BigInt(T)); if (w > T / 2) w -= T; if (g2[i] !== w) { ok2 = false; break; } }
  console.log(`n=${n}: w*x^4 + x with plaintext w exact=${ok2}; ${r2.rounds} refresh round trips`);
  console.log(`n=${n}: (x*y)^8 + 2x + 1 exact=${ok}; ${rounds} refresh round trips; ${ms.toFixed(1)} ms total (${(ms * 1e6 / n).toFixed(0)} ns/element); refresh traffic ${(bytesDown / 1e6).toFixed(2)} MB down, ${(bytesUp / 1e6).toFixed(2)} MB up`);
})().catch((e) => { console.error(e.message); process.exit(1); });
