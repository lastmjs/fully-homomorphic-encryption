// Regression: the planner must reject (or refresh) programs whose noise, not degree, overflows.
const { Client, Server } = require('../node-addon/index.js'); const { compile } = require('../node-addon/trace.js');
const c = new Client(), s = new Server(); const n = 16384, T = 65537;
const xs = Int32Array.from({ length: n }, (_, i) => (i * 37) % 1000), ws = Int32Array.from({ length: n }, (_, i) => (i * 11) % 65537 - 32768);
const X = c.encrypt(xs); const red = (v) => { let r = ((v % BigInt(T)) + BigInt(T)) % BigInt(T); return Number(r > BigInt(T) / 2n ? r - BigInt(T) : r); };
const cases = [
  ['x*w^4 (plain w)', (x, w) => x.mul(w).mul(w).mul(w).mul(w), (x, w) => BigInt(x) * BigInt(w) ** 4n],
  ['x scaled by 30001 six times', (x) => { for (let i = 0; i < 6; i++) x = x.scale(30001); return x; }, (x) => BigInt(x) * 30001n ** 6n],
  ['x^3 * 30000^2', (x) => x.mul(x).mul(x).scale(30000).scale(30000), (x) => BigInt(x) ** 3n * 900000000n],
];
for (const [name, f, ref] of cases) {
  const plain = f.length === 2 ? [1] : [];
  try { compile(f, { plainInputs: plain }); process.exitCode = 1, console.log('FAIL (accepted without refresh):', name); } catch (e) { console.log('ok   rejected:', name); }
  const p = compile(f, { plainInputs: plain, refresh: true });
  p.runAsync(s, async (e) => c.refresh(e), X, ...(plain.length ? [ws] : [])).then((r) => { const d = c.decrypt(r); let bad = 0; for (let i = 0; i < n; i++) if (d[i] !== red(ref(xs[i], ws[i]))) bad++; if (bad) process.exitCode = 1; console.log(bad ? 'FAIL' : 'ok  ', `with refresh (${p.refreshes} refreshes): ${name}: ${bad} wrong slots`); });
}
try { s.mulPlain(X, X); process.exitCode = 1, console.log('FAIL: EncryptedArray accepted as plaintext'); } catch { console.log('ok   EncryptedArray rejected as plaintext'); }
let chain = (x) => { for (let i = 0; i < 12000; i++) x = x.add(x); return x; };
try { compile(chain); process.exitCode = 1; console.log('FAIL: 12000 doublings accepted'); } catch (e) { console.log(/would not decrypt/.test(e.message) ? 'ok   12000-node chain planned iteratively and rejected' : 'FAIL ' + e.message); if (!/would not decrypt/.test(e.message)) process.exitCode = 1; }
