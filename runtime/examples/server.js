// Standalone keyless FHE server. POST bodies are binary: [u32 LE length of A][A bytes][B bytes (optional)].
// Routes: /sum (A), /dot (A, B), /add (A, B), /mul (A, B). Inputs in seeded form (fresh uploads), outputs in full form.
// Usage: PORT=8080 HOST=0.0.0.0 node server.js     (put it behind TLS in production)
const http = require('http');
const fhe = require('../node-addon/fhe31.node');
fhe.init();
const crypto = require('crypto');
const { Server, EncryptedArray } = require('../node-addon/index.js');
const { fromJSON } = require('../node-addon/trace.js');
const srv = new Server();
const MAX_DEGREE = +(process.env.MAX_DEGREE || 3); // exact-decryption capacity of this build (default build: 3)
const SESSION_MS = +(process.env.SESSION_MS || 60000);
const fs = require('fs'), path = require('path');
// Encrypted column store: PUT /col/<name> (seeded ciphertext bytes, validated) -> DATA_DIR/<name>.bgs
// Plans may reference stored columns: plan.columns = { "<input index>": "<name>" } (those inputs are not in the body).
const DATA_DIR = process.env.DATA_DIR || path.join(require('os').tmpdir(), 'fhe-columns');
fs.mkdirSync(DATA_DIR, { recursive: true });
const NAME = /^[a-z0-9_-]{1,64}$/;
const colPath = (name) => { if (!NAME.test(name)) throw new Error('bad column name'); return path.join(DATA_DIR, name + '.bgs'); };
const sessions = new Map(); // id -> { resolve, reply, timer }
// Deep programs: POST /run  body = [u32 jsonLen][plan JSON][u32 len][seeded input]...  -> reply frame
//                POST /continue/<id> body = seeded fresh encryption of the requested refresh -> reply frame
// Reply frame: [u8 kind][16-byte id if kind == 1][ciphertext bytes]; kind 0 = final result, 1 = please refresh.
function frame(kind, id, bytes) { return Buffer.concat([Buffer.from([kind]), id ? Buffer.from(id, 'hex') : Buffer.alloc(0), bytes]); }
async function runProgram(body, reply) {
  let o = 0; const rd = () => { if (o + 4 > body.length) throw new Error('short body'); const v = body.readUInt32LE(o); o += 4; return v; };
  const jl = rd(); if (o + jl > body.length) throw new Error('bad length'); const plan = JSON.parse(body.subarray(o, o + jl).toString()); o += jl;
  const prog = fromJSON(plan, { maxDegree: MAX_DEGREE, refresh: true });
  const plainSet = new Set(plan.plainInputs ?? []);
  const cols = plan.columns ?? {}; if (typeof cols !== 'object' || Array.isArray(cols)) throw new Error('bad columns');
  const ins = [];
  const fillStored = () => { while (String(ins.length) in cols) ins.push(EncryptedArray.fromBytes(fs.readFileSync(colPath(cols[String(ins.length)])), true)); };
  fillStored();
  while (o < body.length) { const l = rd(); if (o + l > body.length) throw new Error('bad length'); const bytes = body.subarray(o, o + l); o += l;
    if (plainSet.has(ins.length)) { if (l % 4) throw new Error('plaintext input must be Int32 LE'); const a = new Int32Array(l / 4); for (let i = 0; i < a.length; i++) a[i] = bytes.readInt32LE(4 * i); ins.push(srv.encodePlain(a)); }
    else ins.push(EncryptedArray.fromBytes(bytes, true)); fillStored(); }
  if (ins.length !== plan.inputs) throw new Error(`expected ${plan.inputs} inputs`);
  let current = reply; // each HTTP request gets exactly one reply
  const refresh = (enc) => new Promise((resolve, reject) => {
    const id = crypto.randomBytes(16).toString('hex');
    const timer = setTimeout(() => { sessions.delete(id); reject(new Error('refresh timed out')); }, SESSION_MS);
    sessions.set(id, { resolve: (fresh, nextReply) => { clearTimeout(timer); current = nextReply; resolve(fresh); } });
    current(200, frame(1, id, enc.toBytes()));
  });
  const out = await prog.runAsync(srv, refresh, ...ins);
  current(200, frame(0, null, out.toBytes()));
}
const MAX_BODY = +(process.env.MAX_BODY || 512 * 1024 * 1024);
function readBody(req) {
  return new Promise((res, rej) => { const chunks = []; let size = 0;
    req.on('data', (c) => { size += c.length; if (size > MAX_BODY) { rej(new Error('body too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => res(Buffer.concat(chunks))); req.on('error', rej); });
}
const ops = { '/sum': (a) => fhe.sum(a), '/dot': (a, b) => fhe.dot(a, b), '/add': (a, b) => fhe.add(a, b), '/mul': (a, b) => fhe.mul(a, b) };
// Optional auth: with FHE_TOKEN set, every request needs "Authorization: Bearer <token>" (constant-time compare).
const TOKEN = process.env.FHE_TOKEN ? crypto.createHash('sha256').update(process.env.FHE_TOKEN).digest() : null;
const authorized = (req) => { if (!TOKEN) return true; const m = /^Bearer (.+)$/.exec(req.headers.authorization || ''); if (!m) return false;
  return crypto.timingSafeEqual(crypto.createHash('sha256').update(m[1]).digest(), TOKEN); };
http.createServer(async (req, res) => {
  if (!authorized(req)) { res.writeHead(401).end(); return; }
  const reply = (code, bytes) => res.writeHead(code, { 'content-type': 'application/octet-stream' }).end(bytes);
  if (req.method === 'POST' && req.url === '/run') {
    try { const body = await readBody(req); await runProgram(body, (c, b) => reply(c, b)); }
    catch (e) { if (!res.headersSent) res.writeHead(400).end(String(e.message)); }
    return;
  }
  const cm = /^\/col\/([a-z0-9_-]{1,64})$/.exec(req.url || '');
  if (req.method === 'PUT' && cm) {
    try { const body = await readBody(req); EncryptedArray.fromBytes(body, true); /* validate before storing */
      fs.writeFileSync(colPath(cm[1]) + '.tmp', body); fs.renameSync(colPath(cm[1]) + '.tmp', colPath(cm[1])); res.writeHead(204).end(); }
    catch (e) { res.writeHead(400).end(String(e.message)); }
    return;
  }
  const m = /^\/continue\/([0-9a-f]{32})$/.exec(req.url || '');
  if (req.method === 'POST' && m) {
    const sess = sessions.get(m[1]); if (!sess) { res.writeHead(404).end('unknown or expired session'); return; }
    try { const body = await readBody(req); const fresh = EncryptedArray.fromBytes(body, true); sessions.delete(m[1]); sess.resolve(fresh, (c, b) => reply(c, b)); }
    catch (e) { res.writeHead(400).end(String(e.message)); }
    return;
  }
  const op = ops[req.url];
  if (req.method !== 'POST' || !op) { res.writeHead(404).end(); return; }
  try {
    const body = await readBody(req);
    if (body.length < 4) throw new Error('short body');
    const la = body.readUInt32LE(0); if (4 + la > body.length) throw new Error('bad length');
    const A = fhe.deserializeSeeded(body.subarray(4, 4 + la));
    const B = body.length > 4 + la ? fhe.deserializeSeeded(body.subarray(4 + la)) : null;
    if (op.length === 2 && !B) throw new Error('this operation needs two operands');
    res.writeHead(200, { 'content-type': 'application/octet-stream' }).end(fhe.serialize(op(A, B)));
  } catch (e) { res.writeHead(400).end(String(e.message)); }
}).listen(+(process.env.PORT || 8080), process.env.HOST || '127.0.0.1', function () { console.log(`FHE server on ${this.address().address}:${this.address().port}`); });
