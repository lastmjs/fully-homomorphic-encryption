// Ordinary JS compiled to encrypted programs; every result is checked against the same function run natively.
const path = require('path');
const { compileJS } = require(path.join(__dirname, '../node-addon/jsfront.js'));
const { SegClient } = require(path.join(__dirname, '../node-addon/segmented.js'));
const { LServer } = require(path.join(__dirname, '../node-addon/leveled.js'));
let sd = 3; const rnd = () => (sd = (sd * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
const col = (n, lo, hi) => Int32Array.from({ length: n }, () => lo + Math.floor(rnd() * (hi - lo + 1)));
let fails = 0;
async function check(name, fn, opts, cols, nativeOpts = {}) {
  let prog; try { prog = compileJS(fn, opts); } catch (e) { fails++; console.log(`FAIL ${name}: ${e.message}`); return; }
  const cl = new SegClient(prog); const sv = prog.segments.map((s, k) => new LServer(s.plan, cl.keys(k)));
  const t0 = Date.now(); const out = await cl.run(cols, (k, enc) => sv[k].runAsync(...enc)); const ms = Date.now() - t0;
  const len = cols[0].length; const outs = Array.isArray(out) ? out : [out]; let bad = 0;
  const native = nativeOpts.native ?? fn;
  const whole = nativeOpts.whole ? native(...cols) : null;
  for (let i = 0; i < len; i++) { const r = whole ? whole[i] : native(...cols.map((c) => c[i])); const rs = Array.isArray(r) ? r : [r];
    rs.forEach((v, j) => { if (outs[j][i] !== +v) bad++; }); }
  if (bad) fails++;
  console.log(`${bad ? 'FAIL' : 'ok'} ${name}: ${prog.segments.length} segment(s), L = ${prog.segments.map((s) => s.plan.levels).join('/')}, ${ms} ms for ${len}${bad ? `, ${bad} wrong` : ''}`); }
async function refuse(name, fn, opts, pat) { try { compileJS(fn, opts); fails++; console.log(`FAIL ${name}: compiled`); } catch (e) { const ok = pat.test(e.message); if (!ok) fails++; console.log(`${ok ? 'ok' : 'FAIL'} ${name} refused: ${e.message.slice(0, 90)}`); } }
(async () => {
  const N = 5000, age = col(N, 0, 99), inc = col(N, 0, 200), a = col(N, -20, 20), b = col(N, -20, 20);
  await check('arithmetic', (x, y) => 3 * x * y - 2 * y + 7, { inputs: { x: [-20, 20], y: [-20, 20] } }, [a, b]);
  await check('ternary chain on one value (one table)', (age) => (age > 60 ? 3 : age > 40 ? 2 : age < 18 ? 0 : 1), { inputs: { age: [0, 99] } }, [age]);
  await check('compare two values, select', (x, y) => (x > y ? x - y : 2 * y), { inputs: { x: [-20, 20], y: [-20, 20] } }, [a, b]);
  await check('Math.max / min / abs', (x, y) => Math.max(x, y) + Math.min(x, 0) * Math.abs(y), { inputs: { x: [-20, 20], y: [-20, 20] } }, [a, b]);
  await check('relu, clamp, integer division', (x) => Math.min(Math.max(x, 0), 15) + Math.floor(x / 3) + (x % 4), { inputs: { x: [-20, 20] } }, [a]);
  await check('user function of one value (tabulated)', function f(x) { function isPrime(n) { if (n < 2) return false; for (let d = 2; d * d <= n; d++) if (n % d === 0) return false; return true; } return isPrime(x) ? x : 0; }, { inputs: { x: [0, 99] } }, [age]);
  await check('loops unrolled at compile time', (x) => { let s = 0; for (let i = 1; i <= 4; i++) s += i * x; return s; }, { inputs: { x: [-20, 20] } }, [a]);
  await check('logic && || !', (x, y) => ((x > 0 && y > 0) || !(x < -10) ? 1 : 0), { inputs: { x: [-20, 20], y: [-20, 20] } }, [a, b]);
  await check('scoring with two inputs and constants from scope', (age, income) => { const risk = age > 60 ? 3 : age > 40 ? 2 : 1; return Math.min(income * risk, LIMIT); },
    { inputs: { age: [0, 99], income: [0, 200] }, scope: { LIMIT: 450 } }, [age, inc], { native: (age, income) => Math.min(income * (age > 60 ? 3 : age > 40 ? 2 : 1), 450) });
  await check('two outputs', (x, y) => [x * y, x > y], { inputs: { x: [-20, 20], y: [-20, 20] } }, [a, b]);
  // a loop of one value collapses into a single table (all lazy); two values force real products and tables
  await check('loop of one value: one table', (x) => { let v = x; for (let i = 0; i < 6; i++) v = Math.floor((v * v) / 64) + x; return v; }, { inputs: { x: [0, 30] } }, [col(N, 0, 30)]);
  await check('deep: v = (v * y) % 13 + x, 4 times (segments)', (x, y) => { let v = x; for (let i = 0; i < 4; i++) v = ((v * y) % 13) + x; return v; }, { inputs: { x: [0, 7], y: [0, 7] }, maxDepth: 10 }, [col(N, 0, 7), col(N, 0, 7)]);
  const oh = col(N, 0, 15);
  await check('one-hot input: any function, no product', (x) => (x * x * x) % 17, { inputs: { x: { onehot: [0, 15] } } }, [oh]);
  const tot = col(300, -5, 5);
  await check('sum of a column', (x) => x * 300 - sum(x), { inputs: { x: [-5, 5] }, maxLength: 300 }, [tot], { native: (x) => x.map((v) => v * 300 - x.reduce((p, q) => p + q, 0)), whole: true, });
  await refuse('if on an encrypted value', (x) => { if (x > 3) return 1; return 0; }, { inputs: { x: [0, 9] } }, /ternary/);
  await refuse('possible wrap', (x, y) => x * y * x, { inputs: { x: [-100, 100], y: [-100, 100] } }, /wrap/);
  await refuse('table too wide', (x) => (x > 5 ? 1 : 0), { inputs: { x: [0, 5000] } }, /table/);
  await refuse('undeclared input', (x, y) => x + y, { inputs: { x: [0, 9] } }, /declare/);
  await refuse('division by encrypted', (x, y) => Math.floor(x / y), { inputs: { x: [0, 9], y: [1, 9] } }, /dividing/);
  if (fails) process.exitCode = 1;
})();
