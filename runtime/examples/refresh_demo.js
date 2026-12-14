// Unbounded depth with client-aided refresh. Program: y = x^16 + 3x computed by repeated squaring (degree 17 total),
// on a build whose exact capacity is degree 3. The planner inserts refreshes; here refresh is in-process
// (a real deployment does an HTTP round trip to the key holder: 12 B/element up seeded, 24 B/element down).
const { Client, Server } = require('../node-addon/index.js');
const { compile } = require('../node-addon/trace.js');
const client = new Client(), server = new Server();
const n = 1 << (+process.argv[2] || 16), T = 65537;
const xs = Int32Array.from({ length: n }, (_, i) => (i * 37) % 1000);
const prog = compile((x) => { let p = x; for (let k = 0; k < 4; k++) p = p.mul(p); return p.add(x.scale(3)); }, { maxDegree: 3, refresh: true });
console.log(`plan: ${prog.nodes} nodes, ${prog.refreshes} refresh points, max degree ${prog.degree}`);
let refreshMs = 0;
const refresh = async (e) => { const t = performance.now(); const r = client.refresh(e); refreshMs += performance.now() - t; return r; };
(async () => {
  const X = client.encrypt(xs);
  const t0 = performance.now(); const Y = await prog.runAsync(server, refresh, X); const total = performance.now() - t0;
  const got = client.decrypt(Y);
  const pm = (a, e) => { let r = 1n, b = BigInt(a); for (let i = 0; i < e; i++) r = r * b % BigInt(T); return Number(r); };
  let ok = true; for (let i = 0; i < n; i++) { let w = (pm(xs[i], 16) + 3 * xs[i]) % T; if (w > T / 2) w -= T; if (got[i] !== w) { ok = false; break; } }
  console.log(`n=${n}: x^16 + 3x exact=${ok}; total ${total.toFixed(1)} ms = ${(total * 1e6 / n).toFixed(0)} ns/element, of which refresh ${refreshMs.toFixed(1)} ms (${(refreshMs * 1e6 / n / prog.refreshes).toFixed(0)} ns/element per refresh)`);
  try { compile((x) => x.mul(x).mul(x).mul(x), { maxDegree: 3 }); } catch (e) { console.log('without refresh:', e.message); }
})();
