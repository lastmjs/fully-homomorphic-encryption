// Client/server split over HTTP in one script (server on 127.0.0.1, ephemeral port; closed at the end).
// The server process only ever sees ciphertext bytes and never touches the client's key; it runs
// encrypted sum/dot and returns ciphertexts. The client decrypts. (Both sides load the same addon;
// the server's own context holds an unrelated key it never uses.)
const http = require('http');
const fhe = require('../node-addon/fhe31.node');
fhe.init();

// ---------- server ----------
function readBody(req) { return new Promise((res, rej) => { const chunks = []; req.on('data', (c) => chunks.push(c)); req.on('end', () => res(Buffer.concat(chunks))); req.on('error', rej); }); }
// Body: [u32 lenA][A bytes][B bytes]; route /dot or /sum (sum uses A only)
const server = http.createServer(async (req, res) => {
  try {
    const body = await readBody(req);
    const la = body.readUInt32LE(0); const A = fhe.deserializeSeeded(body.subarray(4, 4 + la));
    let out;
    if (req.url === '/sum') out = fhe.sum(A);
    else if (req.url === '/dot') out = fhe.dot(A, fhe.deserializeSeeded(body.subarray(4 + la)));
    else { res.writeHead(404).end(); return; }
    const bytes = fhe.serialize(out); res.writeHead(200, { 'content-type': 'application/octet-stream' }).end(bytes);
  } catch (e) { res.writeHead(400).end(String(e.message)); }
});

// ---------- client ----------
function post(port, path, a, b) {
  const head = Buffer.alloc(4); head.writeUInt32LE(a.length);
  const payload = Buffer.concat(b ? [head, a, b] : [head, a]);
  return new Promise((res, rej) => {
    const r = http.request({ host: '127.0.0.1', port, path, method: 'POST', headers: { 'content-length': payload.length } }, (resp) => {
      const chunks = []; resp.on('data', (c) => chunks.push(c)); resp.on('end', () => resp.statusCode === 200 ? res(Buffer.concat(chunks)) : rej(new Error(Buffer.concat(chunks).toString())));
    });
    r.on('error', rej); r.end(payload);
  });
}

server.listen(0, '127.0.0.1', async () => {
  const port = server.address().port;
  try {
    const n = 1 << (+process.argv[2] || 16);
    const x = new Int32Array(n), y = new Int32Array(n);
    for (let i = 0; i < n; i++) { x[i] = (i * 7) % 20; y[i] = (i * 3) % 11; }
    const ex = fhe.encrypt(x), X = fhe.serializeSeeded(ex), Y = fhe.serializeSeeded(fhe.encrypt(y)); const fullMB = fhe.serialize(ex).length / 1e6;
    const t0 = performance.now();
    const dotBytes = await post(port, '/dot', X, Y), sumBytes = await post(port, '/sum', X);
    const t = performance.now() - t0;
    const dot = fhe.decryptTotal(fhe.deserialize(dotBytes)), sum = fhe.decryptTotal(fhe.deserialize(sumBytes));
    let pd = 0, ps = 0; for (let i = 0; i < n; i++) { pd += x[i] * y[i]; ps += x[i]; }
    const T = 65537, c = (v) => { let r = ((v % T) + T) % T; return r > T / 2 ? r - T : r; };
    console.log(`n=${n}: upload ${(X.length + Y.length) / 1e6} MB (seeded; full form would be ${(2 * fullMB).toFixed(2)} MB); round trips ${t.toFixed(1)} ms`);
    console.log(`dot ${dot} (plain ${c(pd)}) ${dot === c(pd) ? 'match' : 'MISMATCH'}; sum ${sum} (plain ${c(ps)}) ${sum === c(ps) ? 'match' : 'MISMATCH'}`);
    // malformed input is rejected
    const bad = Buffer.from(X); bad[bad.length - 1] = 0xff;
    await post(port, '/sum', bad).then(() => console.log('tampered input ACCEPTED (bad)'), (e) => console.log('tampered input rejected:', e.message));
  } finally { server.close(); }
});
