// Standalone keyless FHE server. POST bodies are binary: [u32 LE length of A][A bytes][B bytes (optional)].
// Routes: /sum (A), /dot (A, B), /add (A, B), /mul (A, B). Inputs in seeded form (fresh uploads), outputs in full form.
// Usage: PORT=8080 HOST=0.0.0.0 node server.js     (put it behind TLS in production)
const http = require('http');
const fhe = require('../node-addon/fhe31.node');
fhe.init();
const crypto = require('crypto');
const { Server, EncryptedArray } = require('../node-addon/index.js');
const { fromJSON } = require('../node-addon/trace.js');
const leveled = require('../node-addon/leveled.js');
// Leveled programs (server-side depth, no client round trip):
//   POST /leveled/keys        body = leveled.encodeKeys(plan, keys) -> 32-hex key id (plan + evaluation keys held in memory)
//   POST /leveled/run/<id>    body = leveled.encodeRun(plan, inputs) -> leveled.encodeOut(result)
// At most MAX_LKEYS key sets are held (the oldest is evicted); DELETE /leveled/keys/<id> drops one.
//   PUT /leveled/col/<name>   body = leveled.encodeInput(client.encrypt(...)) -> stored (same quota as /col)
//   a run input { stored: '<name>' } then reads it from the store (upload once, query many times).
const MAX_LKEYS = +(process.env.MAX_LKEYS || 8); const lkeys = new Map();
// Unused masked-upload masks held per key set (POST /leveled/mask/<id>); one one-hot mask block is a few MB in memory.
const MAX_MASKS = +(process.env.MAX_MASKS || 48);
// packed masks the server prepares ahead (rotated apart, ~50 ciphertexts each); later ones are prepared when used
const MAX_PREPARED = +(process.env.MAX_PREPARED || 4);
const srv = new Server();
const MAX_DEGREE = Number(process.env.MAX_DEGREE || 12); // optional extra degree cap; the noise budget is always enforced
if (!Number.isInteger(MAX_DEGREE) || MAX_DEGREE < 1 || MAX_DEGREE > 12) throw new Error('MAX_DEGREE must be an integer in [1, 12]');
const PARAMS = srv.params();
const MAX_NODES = +(process.env.MAX_NODES || 2000), MAX_SESSIONS = +(process.env.MAX_SESSIONS || 16), MAX_JSON = 1 << 20;
let active = 0; // /run programs in flight (including those parked waiting for a refresh)
const SESSION_MS = +(process.env.SESSION_MS || 60000);
const fs = require('fs'), path = require('path');
// Encrypted column store: PUT /col/<name> (seeded ciphertext bytes, validated) -> DATA_DIR/<name>.bgs; DELETE /col/<name>.
// Total size capped by MAX_STORE (507 when full).
// Plans may reference stored columns: plan.columns = { "<input index>": "<name>" } (those inputs are not in the body).
// Default: a private directory in the server user's home (not a shared /tmp path another user could pre-create).
const DATA_DIR = process.env.DATA_DIR || path.join(require('os').homedir(), '.fhe-columns');
fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
{ const st = fs.lstatSync(DATA_DIR);
  if (!st.isDirectory() || (process.getuid && st.uid !== process.getuid()) || (st.mode & 0o077)) throw new Error(`DATA_DIR ${DATA_DIR} must be a directory owned by this user with mode 0700`); }
const NAME = /^[a-z0-9_-]{1,64}$/;
const MAX_STORE = +(process.env.MAX_STORE || 8 * 1024 ** 3); // total bytes of stored columns
const storeBytes = () => fs.readdirSync(DATA_DIR).filter((f) => f.endsWith('.bgs') || f.endsWith('.blv')).reduce((t, f) => t + fs.statSync(path.join(DATA_DIR, f)).size, 0);
const lcolPath = (name) => { if (!NAME.test(name)) throw new Error('bad column name'); return path.join(DATA_DIR, name + '.blv'); };
const readLcol = (name) => { try { return fs.readFileSync(lcolPath(name)); } catch (e) { if (e.message === 'bad column name') throw e; throw new Error(`no such column: ${name}`); } };
const colPath = (name) => { if (!NAME.test(name)) throw new Error('bad column name'); return path.join(DATA_DIR, name + '.bgs'); };
const sessions = new Map(); // id -> { resolve, reply, timer }
// Deep programs: POST /run  body = [u32 jsonLen][plan JSON][u32 len][seeded input]...  -> reply frame
//                POST /continue/<id> body = seeded fresh encryption of the requested refresh -> reply frame
// Reply frame: [u8 kind][16-byte id if kind == 1][ciphertext bytes]; kind 0 = final result, 1 = please refresh.
function frame(kind, id, bytes) { return Buffer.concat([Buffer.from([kind]), id ? Buffer.from(id, 'hex') : Buffer.alloc(0), bytes]); }
async function runProgram(body, reply) {
  let o = 0; const rd = () => { if (o + 4 > body.length) throw new Error('short body'); const v = body.readUInt32LE(o); o += 4; return v; };
  const jl = rd(); if (jl > MAX_JSON || o + jl > body.length) throw new Error('bad plan length'); const plan = JSON.parse(body.subarray(o, o + jl).toString()); o += jl;
  const prog = fromJSON(plan, { maxDegree: MAX_DEGREE, refresh: true, params: PARAMS, maxNodes: MAX_NODES });
  const plainSet = new Set(plan.plainInputs ?? []);
  const cols = plan.columns ?? {}; if (typeof cols !== 'object' || cols === null || Array.isArray(cols)) throw new Error('bad columns');
  for (const k of Object.keys(cols)) { const i = Number(k); if (!Number.isInteger(i) || i < 0 || i >= plan.inputs || plainSet.has(i) || typeof cols[k] !== 'string' || !NAME.test(cols[k])) throw new Error('bad columns'); }
  const ins = [];
  const fillStored = () => { while (Object.hasOwn(cols, String(ins.length))) {
    let bytes; try { bytes = fs.readFileSync(colPath(cols[String(ins.length)])); } catch { throw new Error(`no such column: ${cols[String(ins.length)]}`); }
    ins.push(EncryptedArray.fromBytes(bytes, true)); } };
  fillStored();
  while (o < body.length) { const l = rd(); if (o + l > body.length) throw new Error('bad length'); const bytes = body.subarray(o, o + l); o += l;
    if (plainSet.has(ins.length)) { if (l % 4) throw new Error('plaintext input must be Int32 LE'); const a = new Int32Array(l / 4); for (let i = 0; i < a.length; i++) a[i] = bytes.readInt32LE(4 * i); ins.push(srv.encodePlain(a)); }
    else ins.push(EncryptedArray.fromBytes(bytes, true)); fillStored(); }
  if (ins.length !== plan.inputs) throw new Error(`expected ${plan.inputs} inputs`);
  let current = reply; // the one open HTTP response (the /run, then each /continue in turn)
  const refresh = (enc) => new Promise((resolve, reject) => {
    const id = crypto.randomBytes(16).toString('hex');
    const sess = { taken: false, resolve: (fresh, nextReply) => { clearTimeout(sess.timer); current = nextReply; resolve(fresh); } };
    sess.timer = setTimeout(() => { if (!sess.taken) { sess.taken = true; sessions.delete(id); reject(new Error('refresh timed out')); } }, SESSION_MS);
    sess.expect = enc.info(); // the fresh value must have the same shape as the one sent
    sessions.set(id, sess);
    current(200, frame(1, id, enc.toBytes()));
  });
  try {
    const out = await prog.runAsync(srv, refresh, ...ins);
    current(200, frame(0, null, out.toBytes()));
  } catch (e) { current(400, Buffer.from(publicError(e))); }
}
const publicError = (e) => String(e && e.message || 'error').replace(/\/[^\s]*/g, '<path>');
const MAX_BODY = +(process.env.MAX_BODY || 256 * 1024 * 1024);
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
  const reply = (code, bytes) => { if (res.headersSent || res.writableEnded) return; res.writeHead(code, { 'content-type': 'application/octet-stream' }).end(bytes); };
  if (req.method === 'POST' && req.url === '/run') {
    if (active >= MAX_SESSIONS) { res.writeHead(503).end('busy'); return; }
    active++;
    try { const body = await readBody(req); await runProgram(body, (c, b) => reply(c, b)); }
    catch (e) { if (!res.headersSent) res.writeHead(400).end(publicError(e)); }
    finally { active--; }
    return;
  }
  if (req.method === 'POST' && req.url === '/leveled/keys') {
    try { const { plan, keys } = leveled.decodeKeys(await readBody(req), { maxNodes: MAX_NODES }); const server = new leveled.LServer(plan, keys); server.maxMasks = MAX_MASKS; server.maxPrepared = MAX_PREPARED;
      const id = crypto.randomBytes(16).toString('hex'); lkeys.set(id, server); while (lkeys.size > MAX_LKEYS) lkeys.delete(lkeys.keys().next().value);
      res.writeHead(200, { 'content-type': 'text/plain' }).end(id); }
    catch (e) { res.writeHead(400).end(publicError(e)); }
    return;
  }
  const lm = /^\/leveled\/(run|keys|mask)\/([0-9a-f]{32})$/.exec(req.url || '');
  // offline half of a masked input (LClient.mask): stored, deserialized, used by exactly one later run
  if (lm && req.method === 'POST' && lm[1] === 'mask') { const server = lkeys.get(lm[2]); if (!server) { res.writeHead(404).end('unknown key id'); return; }
    try { await server.storeMaskAsync(leveled.decodeMask(await readBody(req))); res.writeHead(204).end(); } catch (e) { if (!res.headersSent) res.writeHead(400).end(publicError(e)); }
    return; }
  if (lm && req.method === 'DELETE' && lm[1] === 'keys') { res.writeHead(lkeys.delete(lm[2]) ? 204 : 404).end(); return; }
  if (lm && req.method === 'POST' && lm[1] === 'run') {
    const server = lkeys.get(lm[2]); if (!server) { res.writeHead(404).end('unknown key id'); return; }
    if (active >= MAX_SESSIONS) { res.writeHead(503).end('busy'); return; }
    active++;
    try { const ins = leveled.decodeRun(await readBody(req), undefined, readLcol, server.plan.t ?? 65537); reply(200, leveled.encodeOut(await server.runAsync(...ins))); }
    catch (e) { if (!res.headersSent) res.writeHead(400).end(publicError(e)); }
    finally { active--; }
    return;
  }
  const lc = /^\/leveled\/col\/([a-z0-9_-]{1,64})$/.exec(req.url || '');
  if (lc && req.method === 'PUT') {
    try { const body = await readBody(req); leveled.checkInput(body);
      let old = 0; try { old = fs.statSync(lcolPath(lc[1])).size; } catch {}
      if (storeBytes() - old + body.length > MAX_STORE) { res.writeHead(507).end('column store quota exceeded'); return; }
      const tmp = path.join(DATA_DIR, `.${crypto.randomBytes(12).toString('hex')}.tmp`);
      fs.writeFileSync(tmp, body, { flag: 'wx', mode: 0o600 }); fs.renameSync(tmp, lcolPath(lc[1])); res.writeHead(204).end(); }
    catch (e) { if (!res.headersSent) res.writeHead(400).end(publicError(e)); }
    return;
  }
  if (lc && req.method === 'DELETE') { try { fs.unlinkSync(lcolPath(lc[1])); res.writeHead(204).end(); } catch { res.writeHead(404).end('no such column'); } return; }
  const cm = /^\/col\/([a-z0-9_-]{1,64})$/.exec(req.url || '');
  if (req.method === 'PUT' && cm) {
    try { const body = await readBody(req); EncryptedArray.fromBytes(body, true); /* validate before storing */
      let old = 0; try { old = fs.statSync(colPath(cm[1])).size; } catch {}
      if (storeBytes() - old + body.length > MAX_STORE) { res.writeHead(507).end('column store quota exceeded'); return; }
      const tmp = path.join(DATA_DIR, `.${crypto.randomBytes(12).toString('hex')}.tmp`);
      fs.writeFileSync(tmp, body, { flag: 'wx', mode: 0o600 }); fs.renameSync(tmp, colPath(cm[1])); res.writeHead(204).end(); }
    catch (e) { res.writeHead(400).end(publicError(e)); }
    return;
  }
  if (req.method === 'DELETE' && cm) {
    try { fs.unlinkSync(colPath(cm[1])); res.writeHead(204).end(); } catch { res.writeHead(404).end('no such column'); }
    return;
  }
  const m = /^\/continue\/([0-9a-f]{32})$/.exec(req.url || '');
  if (req.method === 'POST' && m) {
    // take the session atomically before reading the body: a retry or a racing timeout can't claim it too
    const sess = sessions.get(m[1]); if (!sess || sess.taken) { res.writeHead(410).end('unknown, used or expired session'); return; }
    sess.taken = true; sessions.delete(m[1]); clearTimeout(sess.timer);
    let fresh; try { fresh = EncryptedArray.fromBytes(await readBody(req), true);
      const got = fresh.info(); if (got.length !== sess.expect.length || got.blocks !== sess.expect.blocks) throw new Error('refreshed value has a different shape'); }
    catch (e) { fresh = null; res.writeHead(400).end(publicError(e)); }
    if (fresh) sess.resolve(fresh, (c, b) => reply(c, b));
    else sess.resolve(null, () => {}); // the program fails on the bad value; its /run response was already sent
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
  } catch (e) { res.writeHead(400).end(publicError(e)); }
}).listen(+(process.env.PORT || 8080), process.env.HOST || '127.0.0.1', function () { console.log(`FHE server on ${this.address().address}:${this.address().port}`); });
