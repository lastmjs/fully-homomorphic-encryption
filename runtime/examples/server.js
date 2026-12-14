// Standalone keyless FHE server. POST bodies are binary: [u32 LE length of A][A bytes][B bytes (optional)].
// Routes: /sum (A), /dot (A, B), /add (A, B), /mul (A, B). Inputs in seeded form (fresh uploads), outputs in full form.
// Usage: PORT=8080 HOST=0.0.0.0 node server.js     (put it behind TLS in production)
const http = require('http');
const fhe = require('../node-addon/fhe31.node');
fhe.init();
const MAX_BODY = +(process.env.MAX_BODY || 512 * 1024 * 1024);
function readBody(req) {
  return new Promise((res, rej) => { const chunks = []; let size = 0;
    req.on('data', (c) => { size += c.length; if (size > MAX_BODY) { rej(new Error('body too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => res(Buffer.concat(chunks))); req.on('error', rej); });
}
const ops = { '/sum': (a) => fhe.sum(a), '/dot': (a, b) => fhe.dot(a, b), '/add': (a, b) => fhe.add(a, b), '/mul': (a, b) => fhe.mul(a, b) };
http.createServer(async (req, res) => {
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
