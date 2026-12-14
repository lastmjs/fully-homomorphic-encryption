// Random programs through compileJS, checked exactly against native JS (or refused with an FheError).
const path = require('path');
const { compileJS, FheError } = require(path.join(__dirname, '../node-addon/jsfront.js'));
const { SegClient } = require(path.join(__dirname, '../node-addon/segmented.js'));
const { LServer } = require(path.join(__dirname, '../node-addon/leveled.js'));
const seed0 = Number(process.env.SEED ?? 1), COUNT = Number(process.env.COUNT ?? 12);
let sd = seed0; const rnd = () => (sd = (sd * 1103515245 + 12345) % 2 ** 31) / 2 ** 31; const ri = (a, b) => a + Math.floor(rnd() * (b - a + 1));
const pick = (xs) => xs[Math.floor(rnd() * xs.length)];
function expr(d, vars) {
  if (d <= 0 || rnd() < 0.25) return rnd() < 0.7 ? pick(vars) : String(ri(-5, 9));
  const a = () => expr(d - 1, vars);
  switch (ri(0, 9)) {
    case 0: return `(${a()} + ${a()})`; case 1: return `(${a()} - ${a()})`; case 2: return `(${a()} * ${ri(-3, 4)})`;
    case 3: return `(${a()} ${pick(['<', '<=', '>', '>=', '===', '!=='])} ${a()} ? ${a()} : ${a()})`;
    case 4: return `Math.${pick(['min', 'max'])}(${a()}, ${a()})`; case 5: return `Math.abs(${a()})`;
    case 6: return `Math.floor(${a()} / ${ri(2, 7)})`; case 7: return `((${a()} % ${ri(2, 9)}) + 0)`;
    case 8: return `(${a()} > ${ri(-5, 5)} && ${a()} < ${ri(0, 9)} ? 1 : 0)`; default: return `(${a()} * ${a()})`;
  }
}
(async () => {
  let ok = 0, refused = 0, fails = 0;
  for (let t = 0; t < COUNT; t++) {
    const nv = ri(1, 3), vars = ['a', 'b', 'c'].slice(0, nv); const body = expr(ri(2, 4), vars); const src = `(${vars.join(', ')}) => ${body}`;
    const inputs = {}; const cols = []; const N = 3000;
    const W = !!process.env.WIDE; for (const v of vars) { const lo = W ? ri(-300, 100) : ri(-30, 10), hi = lo + (W ? ri(0, 1200) : ri(0, 60)); const dig = rnd() < 0.4; inputs[v] = dig ? { digits: [lo, hi] } : [lo, hi];
      cols.push(Int32Array.from({ length: N }, () => ri(lo, hi))); }
    const fn = eval(src); // eslint-disable-line no-eval
    let prog; try { prog = compileJS(src, { inputs }); } catch (e) { if (e instanceof FheError) { refused++; if (process.env.SHOW) console.log(`refused ${src}: ${e.message.slice(0, 100)}`); continue; } fails++; console.log(`FAIL compile ${src} ${JSON.stringify(inputs)}: ${e.stack.split('\n').slice(0, 3).join(' | ')}`); continue; }
    try { const cl = new SegClient(prog); const sv = prog.segments.map((s, k) => new LServer(s.plan, cl.keys(k)));
      const out = await cl.run(cols, (k, enc) => sv[k].runAsync(...enc)); let bad = 0, ex = null;
      for (let i = 0; i < N; i++) { const want = +fn(...cols.map((c) => c[i])); if (out[i] !== want) { bad++; ex ??= [cols.map((c) => c[i]), want, out[i]]; } }
      if (bad) { fails++; console.log(`FAIL ${src} ${JSON.stringify(inputs)}: ${bad} wrong, e.g. inputs ${ex[0]} want ${ex[1]} got ${ex[2]}`); } else ok++;
    } catch (e) { fails++; console.log(`FAIL run ${src}: ${e.message}`); }
  }
  console.log(`${fails ? 'FAIL' : 'ok'} fuzz seed ${seed0}: ${ok} exact, ${refused} refused, ${fails} failed`); if (fails) process.exitCode = 1;
})();
