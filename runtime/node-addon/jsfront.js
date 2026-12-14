'use strict';
// Ordinary JavaScript in, an encrypted program out.
//
//   const prog = compileJS(function score(age, income) {
//     const risk = age > 60 ? 3 : age > 40 ? 2 : 1;        // comparisons and ternaries become tables
//     return Math.min(income * risk, 900) + sum(age) * 0;  // Math.* works; sum() totals a column
//   }, { inputs: { age: [0, 120], income: [0, 300] } });
//   const client = new SegClient(prog); ...                 // see segmented.js: any depth, refreshes when needed
//
// How: the source is parsed (acorn) and only its operators are rewritten into helper calls; loops, `if` on plain
// values, local functions and constants run natively at compile time. On encrypted values:
//   + - *               encrypted arithmetic (value ranges are tracked; a result that could leave +-32768, i.e.
//                       wrap modulo t = 65537, is refused unless { wrap: true })
//   anything else       comparisons, ternaries, && || !, Math.*, / and % by constants, calls of your own functions:
//                       a lazy function of ONE encrypted value, turned into a single table lookup (at most 1025
//                       input values) only when it meets another encrypted value or is returned
//   if / while on an encrypted condition, or two encrypted values inside one table: refused with a hint
const acorn = require('acorn');
const { compileSegmented } = require('./segmented.js');
const { table, LSym, lutDepth } = require('./leveled.js');

const MAX_TABLE = 1025;
// plaintext moduli tried in order (t = 'auto'): the smallest whose +-(t-1)/2 holds every value of the program
const T_CHOICES = [65537, 163841, 557057, 786433];
let T = 65537, HALF = 32768;
class FheError extends Error {}

// ---------- source rewriting ----------
const REWRITE_BIN = new Set(['+', '-', '*', '/', '%', '<', '<=', '>', '>=', '==', '===', '!=', '!==']);
const ROUNDERS = new Set(['floor', 'ceil', 'round', 'trunc']);
function rewrite(source) {
  const ast = acorn.parseExpressionAt(source, 0, { ecmaVersion: 'latest' });
  const children = (n) => { const out = [];
    for (const k of Object.keys(n)) { if (k === 'type' || k === 'start' || k === 'end') continue; const v = n[k];
      if (v && typeof v.type === 'string') out.push(v); else if (Array.isArray(v)) for (const x of v) if (x && typeof x.type === 'string') out.push(x); }
    return out.sort((a, b) => a.start - b.start); };
  const plain = (n) => { let s = '', at = n.start; for (const c of children(n)) { s += source.slice(at, c.start) + emit(c); at = c.end; } return s + source.slice(at, n.end); };
  const isMath = (c, name) => c.type === 'MemberExpression' && !c.computed && c.object.type === 'Identifier' && c.object.name === 'Math' && (!name || c.property.name === name);
  // tests of if / while / do / for: an object is always truthy, so check explicitly that they are plain
  const COND = new Set(['IfStatement', 'WhileStatement', 'DoWhileStatement', 'ForStatement']);
  function emit(n) {
    if (n.__cond) { n.__cond = false; const r = `__fhe.cond(${emit(n)})`; return r; }
    if (COND.has(n.type) && n.test) n.test.__cond = true;
    switch (n.type) {
      case 'BinaryExpression': if (REWRITE_BIN.has(n.operator)) return `__fhe.op(${JSON.stringify(n.operator)}, ${emit(n.left)}, ${emit(n.right)})`; break;
      case 'UnaryExpression': if (n.operator === '-' || n.operator === '!' || n.operator === '+') return `__fhe.un(${JSON.stringify(n.operator)}, ${emit(n.argument)})`; break;
      case 'LogicalExpression': if (n.operator === '&&' || n.operator === '||') return `__fhe.logic(${JSON.stringify(n.operator)}, ${emit(n.left)}, () => (${emit(n.right)}))`; break;
      case 'ConditionalExpression': return `__fhe.sel(${emit(n.test)}, () => (${emit(n.consequent)}), () => (${emit(n.alternate)}))`;
      case 'AssignmentExpression': { const op = n.operator.slice(0, -1);
        if (n.operator !== '=' && REWRITE_BIN.has(op)) { const t = plain(n.left); return `(${t} = __fhe.op(${JSON.stringify(op)}, ${t}, ${emit(n.right)}))`; } break; }
      case 'CallExpression': {
        // Math.floor(a / b) and friends: integer division
        if (isMath(n.callee) && ROUNDERS.has(n.callee.property.name) && n.arguments.length === 1 && n.arguments[0].type === 'BinaryExpression' && n.arguments[0].operator === '/')
          return `__fhe.div(${JSON.stringify(n.callee.property.name)}, ${emit(n.arguments[0].left)}, ${emit(n.arguments[0].right)})`;
        if (n.callee.type === 'Identifier' && n.arguments.every((a) => a.type !== 'SpreadElement'))
          return `__fhe.call(${emit(n.callee)}, [${n.arguments.map(emit).join(', ')}])`;
        break; }
    }
    return plain(n);
  }
  if (!['FunctionExpression', 'ArrowFunctionExpression'].includes(ast.type)) throw new FheError('compileJS: pass a function (function (a, b) { ... } or (a, b) => ...)');
  const params = ast.params.map((p) => { if (p.type !== 'Identifier') throw new FheError('compileJS: parameters must be plain names'); return p.name; });
  // integer literals: candidate digit bases (x % 97 and Math.floor(x / 97) are separable in base 97)
  const lits = new Set(); const scan = (n) => { if (!n || typeof n.type !== 'string') return; if (n.type === 'Literal' && Number.isInteger(n.value) && n.value >= 3 && n.value <= 256) lits.add(n.value); for (const c of children(n)) scan(c); }; scan(ast);
  return { code: emit(ast), params, lits: [...lits] };
}

// ---------- symbolic values ----------
class E { // an encrypted value: an LSym with a range of possible values
  constructor(sym, lo, hi, info = {}) { this.sym = sym; this.lo = lo; this.hi = hi; this.info = info; }
  [Symbol.toPrimitive]() { throw new FheError('an encrypted value was used as a plain value (an if/while/for condition, an array index, a string...): use the ternary operator a ? b : c instead of if, and keep loop bounds plain'); }
}
class U { // a lazy function f of ONE encrypted base value (tabulated on demand)
  constructor(base, f) { this.base = base; this.f = f; }
  [Symbol.toPrimitive]() { return E.prototype[Symbol.toPrimitive](); }
}
class R { // an encrypted integer lo + sum B^k d_k held as one-hot digits d_k in [0, B - 1] (least significant first)
  constructor(digits, B, lo, hi) { this.digits = digits; this.B = B; this.lo = lo; this.hi = hi; }
  [Symbol.toPrimitive]() { return E.prototype[Symbol.toPrimitive](); }
}
class C { // a case split: sum over v of [sel = v] * branch_v, sel a lazy function with few values (kept lazy)
  // branches: Map value -> number | E | U | R. origin (optional): { lin, f }, value = f(lin()) where lin() computes the
  // linear expression the split came from as one encrypted value (the alternative when branches are costly)
  constructor(sel, branches, origin = null) { this.sel = sel; this.branches = branches; this.origin = origin; }
  [Symbol.toPrimitive]() { return E.prototype[Symbol.toPrimitive](); }
}
const isSym = (v) => v instanceof E || v instanceof U || v instanceof R || v instanceof C;
const isNum = (v) => typeof v === 'number' || typeof v === 'boolean';
const num = (v) => (typeof v === 'boolean' ? +v : v);

// Piecewise digit-separable fit: split [0, vals.length) into maximal runs on which vals[u] = sum_k h_k(digit_k(u))
// (mod t) for base B and n digits; any such run costs nothing but its start indicator, since functions of one-hot
// digits are free. Exact elimination mod t over the one-hot features (n * B unknowns). Returns the pieces
// [{ start, h }] (h[k][v] mod t), or null when there are more than maxP pieces.
function sepFit(vals, B, n, t, maxP = 8) {
  const U = n * B, pieces = []; let u = 0;
  const md = (x) => ((x % t) + t) % t; const inv = (a) => { let r = 1, b = md(a), e = t - 2; while (e > 0) { if (e & 1) r = (r * b) % t; b = (b * b) % t; e = Math.floor(e / 2); } return r; };
  const mulm = (a, b) => (a * b) % t; // a, b < t < 2^20: the product is exact in a double
  while (u < vals.length) { const start = u; const rows = []; // basis rows: { piv, a: Float64Array(U) as residues, y }
    const pivOf = new Map();
    for (; u < vals.length; u++) { const a = new Array(U).fill(0); let x = u; for (let k = 0; k < n; k++) { a[k * B + (x % B)] = 1; x = Math.floor(x / B); } let y = md(vals[u]);
      // rows are fully reduced: only the pivots among this point's n features need subtracting
      for (let k = 0, x2 = u; k < n; k++, x2 = Math.floor(x2 / B)) { const col = k * B + (x2 % B); const ri = pivOf.get(col); if (ri === undefined) continue; const rw = rows[ri]; const c = a[col]; if (!c) continue;
        for (let i = 0; i < U; i++) if (rw.a[i]) a[i] = md(a[i] - mulm(c, rw.a[i])); y = md(y - mulm(c, rw.y)); }
      let piv = -1; for (let i = 0; i < U; i++) if (a[i]) { piv = i; break; }
      if (piv < 0) { if (y !== 0) break; continue; } // dependent: consistent, or the run ends here
      const ip = inv(a[piv]); for (let i = 0; i < U; i++) if (a[i]) a[i] = mulm(a[i], ip); y = mulm(y, ip);
      for (const rw of rows) { const c = rw.a[piv]; if (!c) continue; for (let i = 0; i < U; i++) if (a[i]) rw.a[i] = md(rw.a[i] - mulm(c, a[i])); rw.y = md(rw.y - mulm(c, y)); }
      rows.push({ piv, a, y }); pivOf.set(piv, rows.length - 1); }
    // a solution: free unknowns 0, pivots from their rows (rows are fully reduced)
    const h = Array.from({ length: n }, () => new Array(B).fill(0)); for (const rw of rows) h[Math.floor(rw.piv / B)][rw.piv % B] = rw.y;
    pieces.push({ start, h }); if (pieces.length > maxP) return null; }
  return pieces; }
function makeRuntime({ wrap, maxLength, radix = 16, inputRadix = 4, uploadWeight = 1, lits = [] }) {
  const check = (lo, hi, what) => {
    if (!wrap && (lo < -HALF || hi > HALF)) throw wrapErr(`${what}: the value may lie in [${lo}, ${hi}], outside +-${HALF} (plaintext modulus ${T}), so it could wrap. Narrow the input ranges, rescale, or pass { wrap: true } for modular arithmetic`);
    return [Math.max(lo, -HALF), Math.min(hi, HALF)]; };
  const mk = (sym, lo, hi, what) => { const [a, b] = check(lo, hi, what); return new E(sym, a, b); };
  // turn a lazy U into an encrypted table lookup
  // a digit value as an ordinary encrypted value: lo + sum B^k d_k (plaintext-scalar maps of one-hot digits: free)
  const valCache = new WeakMap();
  const toE = (r) => { if (!(r instanceof R)) return r; if (valCache.has(r)) return valCache.get(r);
    let acc = null; r.digits.forEach((d, k) => { const w = r.B ** k; const t = d.map((u) => u * w); acc = acc ? acc.add(t) : t; });
    const e = new E(r.lo ? acc.add(r.lo) : acc, r.lo, r.hi); valCache.set(r, e); return e; };
  // any function of a digit value: nested one-hot tables (depth <= 2 for up to 3 digits). Entries for digit patterns
  // outside [lo, hi] never occur and are 0.
  const radixTable = (r, f) => {
    const n = r.digits.length, B = r.B, val = (u) => { const x = r.lo + u; return x <= r.hi ? num(f(x)) : 0; };
    const vals = []; for (let x = r.lo; x <= r.hi; x++) { const y = num(f(x)); if (!Number.isInteger(y)) throw new FheError(`a function of an encrypted value gave ${y} for input ${x}: only integers can be encrypted (use Math.floor/Math.round)`); vals.push(y); }
    if (vals.every((y) => y === vals[0])) return vals[0];
    if (vals.every((y, i) => y === r.lo + i)) return toE(r);
    const lo = vals.reduce((m, v) => (v < m ? v : m), Infinity), hi = vals.reduce((m, v) => (v > m ? v : m), -Infinity);
    // piecewise linear with few pieces (min, max, clamp, relu, steps, ternaries with linear branches):
    // f = lin_0(x) + sum_p [x >= start_p] (lin_p - lin_{p-1})(x), each indicator digitwise (n - 1 products).
    // Intermediate values may wrap mod t; the result is exact because it lies in range.
    {
      // pieces: greedy maximal runs of constant slope
      const pcs = []; let st = 0; while (st < vals.length) { let en = st; if (en + 1 < vals.length) { const sl = vals[en + 1] - vals[en]; en++; while (en + 1 < vals.length && vals[en + 1] - vals[en] === sl) en++; } pcs.push(st); st = en + 1; }
      const lin = (p) => { const a0 = pcs[p], b0 = Math.min(a0 + 1, (pcs[p + 1] ?? vals.length) - 1); const sl = b0 > a0 ? vals[b0] - vals[a0] : 0; return [sl, vals[a0] - sl * (r.lo + a0)]; };
      const nInd = pcs.length - 1, nMul = pcs.slice(1).filter((_, q) => lin(q + 1)[0] !== lin(q)[0]).length;
      if (pcs.length === 1 || (r.digits.length >= 2 && (nInd * (r.digits.length - 1) + nMul) <= 3 * r.digits.length + 2)) {
        const x = toE(r).sym; const [s0, b0] = lin(0); let acc = s0 ? x.mul(s0).add(b0) : null; let c0 = s0 ? 0 : b0;
        for (let p = 1; p < pcs.length; p++) { const [sp, bp] = lin(p), [sq, bq] = lin(p - 1); const ind = radixGt(r, r.lo + pcs[p] - 1); if (isNum(ind)) continue; // never on (start beyond the range)
          const term = sp === sq ? ind.sym.mul(bp - bq) : ind.sym.mul(x.mul(sp - sq).add(bp - bq));
          acc = acc ? acc.add(term) : term; }
        if (!acc) return c0; if (c0) acc = acc.add(c0);
        return mk(acc, lo, hi, 'piecewise'); } }
    // piecewise digit-separable (floor division, remainders, digit sums, ... on pieces): free per piece but its start
    { const sp = sepOf(r, f); if (sp && (n > 3 || sp.cost < tableCost(r))) { const cen = (v) => (v > T / 2 ? v - T : v);
        const H = (h) => { let a = null, c = 0; r.digits.forEach((d, k) => { const hk = h[k].map(cen); const top = d.extra.hi;
            if (hk.slice(0, top + 1).every((v) => v === hk[0])) { c += hk[0]; return; } const m = d.map((z) => hk[z]); a = a ? a.add(m) : m; });
          return a ? (c ? a.add(c) : a) : c; };
        let acc = H(sp.pieces[0].h);
        for (let p = 1; p < sp.pieces.length; p++) { const ind = radixGt(r, r.lo + sp.pieces[p].start - 1); if (isNum(ind)) { if (num(ind)) acc = H(sp.pieces[p].h); continue; }
          const df = sp.pieces[p].h.map((hk, k) => hk.map((v, z) => (v - sp.pieces[p - 1].h[k][z] + T) % T)); const dd = H(df);
          const term = typeof dd === 'number' ? (dd ? ind.sym.mul(dd) : null) : ind.sym.mul(dd); if (!term) continue;
          acc = typeof acc === 'number' ? term.add(acc) : acc.add(term); }
        if (typeof acc === 'number') return acc; return mk(acc, lo, hi, 'separable'); } }
    const [d0, d1, d2] = r.digits; let sym;
    if (n === 1) sym = d0.map((a) => val(a));
    else if (n === 2) sym = table(d1, d0, (a, b) => val(a * B + b));
    else if (n === 3) { // sum over the top digit of [d2 = a] * table(d1, d0) (a top digit with a constant slice costs nothing)
      for (let a = 0; a < B; a++) { if (a * B * B > r.hi - r.lo) break;
        const sl = []; for (let u = 0; u < B * B; u++) sl.push(val(a * B * B + u));
        const ind = d2.map((z) => +(z === a)); let term;
        if (sl.every((y) => y === sl[0])) { if (sl[0] === 0) continue; term = ind.mul(sl[0]); }
        else term = ind.mul(table(d1, d0, (p, q) => sl[p * B + q]));
        sym = sym ? sym.add(term) : term; }
      if (!sym) return 0;
    } else throw new FheError(`a function of an encrypted value with ${n} digits: at most 3 digits (B^3 values)`);
    return mk(sym, lo, hi, 'table'); };
  const sepMemo = new WeakMap();
  const indCost = (n) => (n <= 1 ? 0 : 2 * n - 3); // one digitwise threshold (balanced tree)
  const sepOf = (r, f) => { let m = sepMemo.get(r); if (!m) sepMemo.set(r, (m = new Map())); if (m.has(f)) return m.get(f);
    const vals = []; for (let x = r.lo; x <= r.hi; x++) vals.push(num(f(x)));
    const n = r.digits.length; const pieces = vals.length > 1 && vals.length <= 1 << 16 ? sepFit(vals, r.B, n, T, 6) : null;
    const res = pieces ? { pieces, cost: (pieces.length - 1) * (indCost(n) + 1) } : null; m.set(f, res); return res; };
  const DEPTH_W = 8; // a level of depth, in products (it enlarges every ciphertext of the segment, and the upload)
  const layoutDepth = (r, f) => { const n = r.digits.length; const sp = sepOf(r, f), e0 = estR0(r, f);
    if (sp && sp.cost <= e0) return sp.pieces.length > 1 ? Math.ceil(Math.log2(Math.max(n, 1))) + 1 : 0;
    if (e0 === 0) return 0; return n <= 3 && e0 >= tableCost(r) ? n - 1 : Math.ceil(Math.log2(Math.max(n, 1))) + 1; };
  const tableCost = (r) => { const n = r.digits.length; return n === 1 ? 0 : n === 2 ? 2 : n === 3 ? 2 * (Math.floor((r.hi - r.lo) / r.B ** 2) + 1) + 1 : Infinity; };
  const piecewiseOk = (r, f) => { const vals = []; for (let x = r.lo; x <= r.hi; x++) vals.push(num(f(x)));
    const pcs = []; let st = 0; while (st < vals.length) { let en = st; if (en + 1 < vals.length) { const sl = vals[en + 1] - vals[en]; en++; while (en + 1 < vals.length && vals[en + 1] - vals[en] === sl) en++; } pcs.push(st); st = en + 1; }
    const n = r.digits.length; return pcs.length === 1 || (n >= 2 && (pcs.length - 1) * (n - 1) + (pcs.length - 1) <= 3 * n + 2); };
  // digitwise comparison of a digit value with a constant: [x > c] as 0/1, n - 1 products
  const gtMemo = new WeakMap();
  const radixGt = (r, c) => { let m = gtMemo.get(r); if (!m) gtMemo.set(r, (m = new Map())); if (!m.has(c)) m.set(c, radixGt0(r, c)); return m.get(c); };
  const radixGt0 = (r, c) => { const u = c - r.lo; if (u < 0) return 1; if (u >= r.B ** r.digits.length - 1 || c >= r.hi) return 0;
    const cd = r.digits.map((_, k) => Math.floor(u / r.B ** k) % r.B);
    // (gt, eq) per digit, combined as a balanced tree, high over low: gt = gt_h + eq_h gt_l, eq = eq_h eq_l (depth log2 n)
    let ps = r.digits.map((d, k) => [d.map((z) => +(z > cd[k])), d.map((z) => +(z === cd[k]))]);
    while (ps.length > 1) { const nx = []; for (let i = 0; i < ps.length; i += 2) { if (i + 1 === ps.length) { nx.push(ps[i]); continue; }
        const [gl, el] = ps[i], [gh, eh] = ps[i + 1]; nx.push([gh.add(eh.mul(gl)), nx.length ? eh.mul(el) : null]); } ps = nx; } // (the lowest node is never a high side: no eq)
    return new E(ps[0][0], 0, 1); };
  const radixEq = (r, c) => { const u = c - r.lo; if (u < 0 || c > r.hi || !Number.isInteger(c)) return 0;
    let g = null; r.digits.forEach((d, k) => { const e = d.map((z) => +(z === Math.floor(u / r.B ** k) % r.B)); g = g ? g.mul(e) : e; }); return new E(g, 0, 1); };
  // two digit values with the same layout: per-digit tables
  const radixGt2 = (x, y) => { let g = null; x.digits.forEach((d, k) => { const e = y.digits[k];
      const gt = table(d, e, (a, b) => +(a > b)); g = g ? gt.add(table(d, e, (a, b) => +(a === b)).mul(g)) : gt; }); return new E(g, 0, 1); };
  const radixEq2 = (x, y) => { let g = null; x.digits.forEach((d, k) => { const e = table(d, y.digits[k], (a, b) => +(a === b)); g = g ? g.mul(e) : e; }); return new E(g, 0, 1); };
  const sameLayout = (x, y) => x instanceof R && y instanceof R && x.B === y.B && x.lo === y.lo && x.digits.length === y.digits.length;
  const not01 = (c) => (isNum(c) ? 1 - num(c) : new E(c.sym.neg().add(1), 0, 1));
  // comparison involving a digit value, or null
  const radixCmp = (op, a, b) => {
    // (with a constant: left lazy; when forced, a step function becomes digitwise thresholds)
    if (sameLayout(a, b)) switch (op) { case '>': return radixGt2(a, b); case '<': return radixGt2(b, a);
      case '>=': return not01(radixGt2(b, a)); case '<=': return not01(radixGt2(a, b));
      case '==': case '===': return radixEq2(a, b); case '!=': case '!==': return not01(radixEq2(a, b)); }
    return null; };
  // a computed wide value as digits: cut here; the key holder re-encodes it (3 digits of a base >= radix)
  const digCache = new WeakMap();
  const redigit = (e, lo = e.lo, hi = e.hi, B0 = 0) => { // (over [lo, hi] containing e's range: two values can share a layout)
    let mc = digCache.get(e); if (!mc) digCache.set(e, (mc = new Map())); const key = `${lo},${hi},${B0}`; if (mc.has(key)) return mc.get(key);
    const n = hi - lo + 1; let B = B0 || radix; if (!B0) while (B ** 3 < n) B++; // B0: a fixed base, any number of digits
    const nd = Math.max(1, Math.ceil(Math.log(n) / Math.log(B) - 1e-9));
    const r = new R(Array.from({ length: nd }, (_, k) => new LSym('digits', [e.sym], { lo: 0, hi: k === nd - 1 ? Math.min(B - 1, Math.floor((hi - lo) / B ** k)) : B - 1, B, off: lo, k })), B, lo, hi);
    mc.set(key, r); return r; };
  // two raw inputs as digits over their common range (the client encodes them: no refresh), else null
  const asDigitPair = (a, b) => { const raw = (v) => v instanceof E && v.sym.op === 'input';
    const dig = (v) => (v instanceof R ? v : raw(v) ? v : null); const x = dig(a), y = dig(b); if (!x || !y || (x instanceof R && y instanceof R)) return null;
    if (x instanceof R || y instanceof R) return null; // mixed layouts: not handled
    const lo = Math.min(x.lo, y.lo), hi = Math.max(x.hi, y.hi); return [redigit(x, lo, hi), redigit(y, lo, hi)]; };
  // distinct values of a lazy function over its base's domain (null when too many or not enumerable)
  const valuesOf = (u, max = 8) => { if (!(u instanceof U)) return null; const b = u.base; if (b.hi - b.lo + 1 > 4096) return null;
    const set = new Set(); for (let x = b.lo; x <= b.hi; x++) { set.add(num(u.f(x))); if (set.size > max) return null; } return [...set]; };
  // x op y where x is a few-valued lazy function and y depends on another digit value: a case split
  const selCache = new WeakMap(); // a small digit value as a selector (one shared object, so cases over it combine)
  const asSel = (x) => { if (x instanceof R && x.hi - x.lo < 8) { if (!selCache.has(x)) selCache.set(x, new U(x, (v) => v)); return selCache.get(x); } return x; };
  const makeCase = (op, a, b) => { for (const [x0, y, sw] of [[a, b, false], [b, a, true]]) { const x = asSel(x0);
      const vs = valuesOf(x); if (!vs || !vs.every(Number.isInteger)) continue;
      const yb = y instanceof R ? y : y instanceof U && y.base instanceof R ? y.base : null; if (!yb || (x.base === yb)) continue;
      const br = new Map(); for (const v of vs) br.set(v, h.op(op, sw ? y : v, sw ? v : y));
      let memo = null; const lin = () => (memo ??= arith(op, a, b));
      return new C(x, br, { lin, f: (z) => z }); } return null; };
  // rough cost (in relinearized products) of forcing a function f of a digit value r
  const estR = (r, f) => { const sp = sepOf(r, f); const e0 = estR0(r, f); return sp ? Math.min(sp.cost, e0) : e0; };
  const estR0 = (r, f) => { const n = r.digits.length; const vals = []; for (let x = r.lo; x <= r.hi; x++) vals.push(num(f(x)));
    let P = 0, st = 0; while (st < vals.length) { let en = st; if (en + 1 < vals.length) { const sl = vals[en + 1] - vals[en]; en++; while (en + 1 < vals.length && vals[en + 1] - vals[en] === sl) en++; } P++; st = en + 1; }
    if (P === 1 || n === 1) return 0; if ((P - 1) * n <= 3 * n + 2) return (P - 1) * n;
    return tableCost(r); };
  const estU = (u) => { if (isNum(u)) return 0; if (u instanceof R) return 0; if (u instanceof U && u.base instanceof R) return estR(u.base, u.f); return 4; };
  const REFRESH = 12; // a client refresh (round trip + re-encrypting digits), in products
  const forceCase = (c) => {
    if (c.origin) { let costCase = estU(c.sel) * 0 + c.branches.size; for (const [, b] of c.branches) costCase += estU(b);
      const e = force(c.origin.lin()); if (e instanceof E) { const n = e.hi - e.lo + 1; let B = radix; while (B ** 3 < n) B++;
        const nd = Math.max(1, Math.ceil(Math.log(n) / Math.log(B) - 1e-9));
        const costRe = REFRESH + estR(new R(Array(nd), B, e.lo, e.hi), c.origin.f);
        if (costRe < costCase) return force(new U(e, c.origin.f)); } }
    let acc = null; let lo = Infinity, hi = -Infinity;
    for (const [v, b] of c.branches) { const fb = force(b); const ind = force(new U(c.sel.base, (x) => +(num(c.sel.f(x)) === v)));
      const [bl, bh] = isNum(fb) ? [num(fb), num(fb)] : [fb.lo, fb.hi]; lo = Math.min(lo, bl, 0); hi = Math.max(hi, bh, 0);
      if (isNum(ind) && !ind) continue; let term;
      if (isNum(ind)) term = fb; else if (isNum(fb)) { if (!num(fb)) continue; term = new E(ind.sym.mul(num(fb)), 0, 0); } else term = new E(ind.sym.mul(fb.sym), 0, 0);
      if (isNum(term)) { acc = acc === null ? num(term) : isNum(acc) ? acc + num(term) : new E(acc.sym.add(num(term)), 0, 0); }
      else acc = acc === null ? term : isNum(acc) ? new E(term.sym.add(acc), 0, 0) : new E(acc.sym.add(term.sym), 0, 0); }
    if (acc === null) return 0; if (isNum(acc)) return acc;
    // exact range: the union of the branch ranges (exactly one indicator is 1)
    let l2 = Infinity, h2 = -Infinity; for (const [, b] of c.branches) { const fb = force(b); const [bl, bh] = isNum(fb) ? [num(fb), num(fb)] : [fb.lo, fb.hi]; l2 = Math.min(l2, bl); h2 = Math.max(h2, bh); }
    void lo; void hi; return mk(acc.sym, l2, h2, 'case'); };
  const force = (v) => {
    if (v instanceof C) return forceCase(v);
    if (v instanceof R) return toE(v);
    if (!(v instanceof U)) return v;
    if (v.base instanceof R) return radixTable(v.base, v.f);
    const b = v.base, n = b.hi - b.lo + 1;
    // digits: free for a raw input (the client encodes them), else a refresh. The layout (base) is the cheapest
    // among: base radix (<= 3 digits, any table), base inputRadix and base 10 (piecewise or digit-separable only);
    // each uploaded ciphertext (k - 1 per digit) counts uploadWeight products (default 1: ~320 KB vs ~3 ms).
    if ((n > (b.sym.op === 'input' ? 4 : 32) || n > MAX_TABLE) && !b.sym.onehot) {
      const cands = [redigit(b)]; for (const B of [inputRadix, 10]) if (B >= 2 && B < radix) cands.push(redigit(b, b.lo, b.hi, B));
      // bases from the program's literals (and their divisors' multiples are not tried: a literal is the period of what used it)
      for (const B of lits) { if (B === radix || B === inputRadix || B === 10) continue; const nd = Math.ceil(Math.log(n) / Math.log(B) - 1e-9); if (nd >= 2 && nd * B <= 512) cands.push(redigit(b, b.lo, b.hi, B)); }
      const ups = (r) => r.digits.reduce((a, d) => a + d.extra.hi - d.extra.lo, 0);
      let best = null, bc = Infinity; for (const r of cands) { const c = estR(r, v.f) + uploadWeight * ups(r) + DEPTH_W * layoutDepth(r, v.f); if (c < bc) { bc = c; best = r; } }
      const lutCost = n > MAX_TABLE ? Infinity : 2 * Math.ceil(Math.sqrt(n)) + DEPTH_W * lutDepth(n);
      if (best && (b.sym.op === 'input' ? 0 : REFRESH) + bc < lutCost) return radixTable(best, v.f); }
    if (n > MAX_TABLE) throw new FheError(`a comparison or function of an encrypted value in [${b.lo}, ${b.hi}] needs a table of ${n} entries (at most ${MAX_TABLE}). Narrow its range (input ranges, or Math.min/Math.max to clamp first)`);
    const vals = []; for (let x = b.lo; x <= b.hi; x++) { const r = num(v.f(x)); if (!Number.isInteger(r)) throw new FheError(`a function of an encrypted value gave ${r} for input ${x}: only integers can be encrypted (use Math.floor/Math.round)`); vals.push(r); }
    if (vals.every((r) => r === vals[0])) return vals[0]; // constant function: no table needed
    // affine on the domain (always so for two values, e.g. booleans): a scale and a constant, no table
    if (vals.length >= 2) { const sl = vals[1] - vals[0]; if (vals.every((r, i) => r === vals[0] + sl * i)) { const c0 = vals[0] - sl * b.lo;
        const lo2 = Math.min(vals[0], vals[vals.length - 1]), hi2 = Math.max(vals[0], vals[vals.length - 1]);
        if (sl === 1 && c0 === 0) return b; return mk(sl === 1 ? b.sym.add(c0) : c0 ? b.sym.mul(sl).add(c0) : b.sym.mul(sl), lo2, hi2, 'affine'); } }
    const lo = vals.reduce((m, v) => (v < m ? v : m), Infinity), hi = vals.reduce((m, v) => (v > m ? v : m), -Infinity);
    if (vals.every((r, i) => r === b.lo + i)) return b; // identity
    return mk(b.sym.lut(b.lo, b.hi, (x) => vals[x - b.lo]), lo, hi, 'table');
  };
  // apply a plain JS operation lazily when every symbolic operand shares one base
  const lazy = (args, f) => {
    // a case split with constants (or itself): apply per branch
    // (several case splits over the same selector combine branch by branch)
    { const cs = args.filter((a) => a instanceof C); if (cs.length && cs.every((c) => c.sel === cs[0].sel) && args.every((a) => a instanceof C || isNum(a))) { const c = cs[0];
        const br = new Map(); for (const [v] of c.branches) { const r = lazy(args.map((a) => (a instanceof C ? a.branches.get(v) : a)), f); if (r === null) return null; br.set(v, r); }
        const og = cs.every((d) => d.origin && d.origin.lin === c.origin?.lin) ? { lin: c.origin.lin, f: (z) => f(...args.map((a) => (a instanceof C ? a.origin.f(z) : a))) } : null;
        return new C(c.sel, br, og); }
      if (cs.length) return null; }
    const syms = args.filter(isSym); if (!syms.length) return f(...args.map(num));
    const bases = new Set(syms.map((s) => (s instanceof U ? s.base : s)));
    if (bases.size === 1) { const base = [...bases][0];
      return new U(base, (x) => f(...args.map((a) => (a instanceof U ? a.f(x) : isSym(a) ? x : num(a))))); }
    return null; };
  const arith = (op, a, b) => {
    a = force(a); b = force(b); if (isNum(a) && isNum(b)) return ({ '+': (x, y) => x + y, '-': (x, y) => x - y, '*': (x, y) => x * y })[op](num(a), num(b));
    const sa = isNum(a) ? num(a) : a.sym, sb = isNum(b) ? num(b) : b.sym;
    if (op === '+') { if (isNum(a)) return mk(b.sym.add(sa), b.lo + sa, b.hi + sa, 'a + b'); if (isNum(b)) return mk(a.sym.add(sb), a.lo + sb, a.hi + sb, 'a + b'); return mk(a.sym.add(b.sym), a.lo + b.lo, a.hi + b.hi, 'a + b'); }
    if (op === '-') { if (isNum(a)) return mk(b.sym.neg().add(sa), sa - b.hi, sa - b.lo, 'a - b'); if (isNum(b)) return mk(a.sym.add(-sb), a.lo - sb, a.hi - sb, 'a - b'); return mk(a.sym.sub(b.sym), a.lo - b.hi, a.hi - b.lo, 'a - b'); }
    const [x, y] = isNum(a) ? [b, sa] : [a, sb];
    if (isNum(a) || isNum(b)) { if (!Number.isInteger(y)) throw new FheError(`multiplying an encrypted value by ${y}: only integers`); if (y === 0) return 0; const c = [x.lo * y, x.hi * y]; return mk(x.sym.mul(y), Math.min(...c), Math.max(...c), 'a * b'); }
    const c = [a.lo * b.lo, a.lo * b.hi, a.hi * b.lo, a.hi * b.hi]; return mk(a.sym.mul(b.sym), Math.min(...c), Math.max(...c), 'a * b'); };
  const JSOP = { '/': (x, y) => x / y, '%': (x, y) => x % y, '<': (x, y) => x < y, '<=': (x, y) => x <= y, '>': (x, y) => x > y, '>=': (x, y) => x >= y,
    '==': (x, y) => x == y, '===': (x, y) => x === y, '!=': (x, y) => x != y, '!==': (x, y) => x !== y }; // eslint-disable-line eqeqeq
  const h = {
    op(op, a, b) {
      if (!isSym(a) && !isSym(b)) { switch (op) { case '+': return a + b; case '-': return a - b; case '*': return a * b; default: return JSOP[op](a, b); } }
      if (op === '+' || op === '-' || op === '*') {
        if ((op === '+') && (typeof a === 'string' || typeof b === 'string')) throw new FheError('an encrypted value cannot be put in a string');
        { const c = makeCase(op, a, b); if (c) return c; }
        const l = lazy([a, b], (x, y) => ({ '+': x + y, '-': x - y, '*': x * y })[op]); // stays lazy if one base and already lazy
        if (l instanceof C) return l; // case splits stay lazy branch by branch
        // stays a table when already lazy, or when the base is one-hot (any function of it costs no product)
        // (x * x of one small-range value also stays lazy: a later table absorbs it, and an early product would
        // widen the range past what a table can hold)
        // (any function of a raw input also stays lazy: forcing it is free on the client's digits, or affine)
        if (l instanceof U && (a instanceof U || b instanceof U || l.base instanceof R || (l.base instanceof E && (l.base.sym.onehot || l.base.sym.op === 'input' || (isSym(a) && isSym(b) && l.base.hi - l.base.lo < MAX_TABLE))))) return l;
        return arith(op, a, b); }
      { const rc = radixCmp(op, a, b); if (rc !== null) return rc; }
      if ((op === '/' || op === '%') && isSym(b)) throw new FheError(`dividing by an encrypted value is not supported (${op})`);
      const l = lazy([a, b], JSOP[op]); if (l !== null) return l;
      // comparisons of two different encrypted values: compare their difference (one base)
      if (['<', '<=', '>', '>=', '==', '===', '!=', '!=='].includes(op)) { const pr = asDigitPair(a, b); if (pr) { const rc = radixCmp(op, pr[0], pr[1]); if (rc !== null) return rc; }
        const d = arith('-', a, b); return lazy([d, 0], JSOP[op]); }
      throw new FheError(`${op} of two different encrypted values is not supported`); },
    cond(c) { if (isSym(c)) throw new FheError('an if/while/for condition depends on an encrypted value: use the ternary operator a ? b : c (both branches are computed), and keep loop bounds plain'); return c; },
    un(op, a) { if (!isSym(a)) return op === '-' ? -a : op === '+' ? +a : !a;
      if (op === '-' && a instanceof E) return arith('-', 0, a); return lazy([a], op === '-' ? (x) => -x : op === '+' ? (x) => +x : (x) => !x); },
    logic(op, a, bf) { if (!isSym(a)) return op === '&&' ? a && bf() : a || bf();
      const b = bf(); return h.sel(a, () => (op === '&&' ? b : a), () => (op === '&&' ? a : b)); },
    sel(c, af, bf) { if (!isSym(c)) return c ? af() : bf();
      const a = af(), b = bf(); const l = lazy([c, a, b], (x, y, z) => (x ? y : z)); if (l !== null) return l;
      // different bases: cond as 0/1, then b + cond * (a - b)
      const cc = force(lazy([c], (x) => (x ? 1 : 0))); if (isNum(cc)) return cc ? a : b;
      const fa = force(a), fb = force(b); const r = h.op('+', h.op('*', cc, h.op('-', fa, fb)), fb);
      // the result is a or b: its range is the union (the arithmetic range is wider and would cost wider tables later)
      if (r instanceof E) { const lr = (v) => (isNum(v) ? [num(v), num(v)] : [v.lo, v.hi]); const [al, ah] = lr(fa), [bl, bh] = lr(fb); return new E(r.sym, Math.min(al, bl), Math.max(ah, bh)); }
      return r; },
    div(mode, a, b) { if (!isSym(a) && !isSym(b)) return Math[mode](a / b); if (isSym(b)) throw new FheError('dividing by an encrypted value is not supported');
      return lazy([a, b], (x, y) => Math[mode](x / y)); },
    call(f, args) { if (typeof f !== 'function') throw new FheError('calling a non-function');
      if (!args.some(isSym) || f.__fhe) return f(...args);
      const l = lazy(args, (...xs) => f(...xs)); if (l !== null) return l;
      // several encrypted arguments: run the function itself on them (works when its body only uses supported operations)
      return f(...args); },
  };
  // Math with encrypted-aware functions (min/max with several bases use one table of a difference)
  const M = Object.create(Math);
  for (const k of Object.getOwnPropertyNames(Math)) if (typeof Math[k] === 'function') M[k] = (...xs) => { if (!xs.some(isSym)) return Math[k](...xs);
    if ((k === 'max' || k === 'min') && xs.length === 2 && asDigitPair(xs[0], xs[1])) xs = asDigitPair(xs[0], xs[1]);
    if ((k === 'max' || k === 'min') && xs.length === 2 && sameLayout(xs[0], xs[1])) { const [x, y] = xs; const c = radixGt2(x, y); // c ? x : y for max
      const [p, q] = k === 'max' ? [x, y] : [y, x]; return h.op('+', h.op('*', c, h.op('-', toE(p), toE(q))), toE(q)); }
    { const l = lazy(xs, Math[k]); if (l !== null) return l; }
    if ((k === 'max' || k === 'min') && xs.length >= 2) { return xs.reduce((p, q) => { const d = h.op('-', p, q); const r = force(lazy([d], (x) => (k === 'max' ? Math.max(x, 0) : Math.min(x, 0)))); return h.op('+', q, r); }); }
    throw new FheError(`Math.${k} of several different encrypted values is not supported`); };
  M.__fhe = true;
  const sum = (v) => { v = force(v); if (isNum(v)) throw new FheError('sum() of a plain value'); if (!maxLength) throw new FheError('sum(): pass { maxLength } (the most elements a column will have) so the total range is known');
    return mk(v.sym.sum(), v.lo * maxLength, v.hi * maxLength, 'sum()'); };
  sum.__fhe = true;
  return { h, M, sum, force };
}

/**
 * Compile an ordinary JS function into a segmented encrypted program.
 * inputs: { name: [lo, hi] } for encrypted columns, { name: { plain: [lo, hi] } } for server-known columns,
 *         { name: { onehot: [lo, hi] } } for one-hot encrypted columns (cheap tables; see leveled.js).
 * scope:  { name: value } plain constants and helper functions the source refers to (the source is recompiled,
 *         so it does not see the variables around it).
 */
const wrapErr = (m) => Object.assign(new FheError(m), { wrapError: true });
function compileJS(fn, opts = {}) {
  const { t = 'auto', wrap = false } = opts;
  const ts = t === 'auto' ? (wrap ? [65537] : T_CHOICES) : [t];
  for (let i = 0; i < ts.length; i++) { const [pT, pH] = [T, HALF]; T = ts[i]; HALF = (T - 1) / 2;
    try { const prog = compileJS1(fn, opts); prog.t = T; return prog; }
    catch (e) { if (!(e instanceof FheError && e.wrapError && i + 1 < ts.length)) throw e; }
    finally { T = pT; HALF = pH; } }
}
function compileJS1(fn, { inputs = {}, maxDepth = 12, maxLength, wrap = false, scope = {}, radix = 16, inputRadix = 4, uploadWeight = 1 } = {}) {
  if (!Number.isInteger(radix) || radix < 2 || radix > 64) throw new FheError('radix: 2..64');
  const source = typeof fn === 'function' ? fn.toString() : String(fn);
  const { code, params, lits } = rewrite(source);
  const decl = params.map((p) => { const d = inputs[p]; if (d === undefined) throw new FheError(`input ${p}: declare its range, e.g. inputs: { ${p}: [0, 100] }`); return d; });
  const plainInputs = [], onehot = {};
  decl.forEach((d, i) => { if (d && d.digits) { const [lo, hi] = d.digits; if (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi) || lo > hi) throw new FheError(`input ${params[i]}: { digits: [lo, hi] }`);
      if (hi - lo >= radix ** 3) throw new FheError(`input ${params[i]}: at most ${radix ** 3} values as digits (3 digits of base ${radix}); pass a larger radix`); return; }
    if (d && d.plain) { if (!Array.isArray(d.plain) || d.plain.length !== 2) throw new FheError(`input ${params[i]}: { plain: [lo, hi] }`); plainInputs.push(i); } else if (d && d.onehot) onehot[i] = d.onehot;
    else if (!Array.isArray(d) || d.length !== 2 || !d.every(Number.isSafeInteger) || d[0] > d[1]) throw new FheError(`input ${params[i]}: a range [lo, hi] of integers`); });
  const rt = makeRuntime({ wrap, maxLength, radix, inputRadix, uploadWeight, lits });
  const names = Object.keys(scope).filter((k) => /^[A-Za-z_$][\w$]*$/.test(k) && !['__fhe', 'Math', 'sum'].includes(k));
  const make = new Function('__fhe', 'Math', 'sum', ...names, `"use strict"; return (${code});`); // eslint-disable-line no-new-func
  const user = make(rt.h, rt.M, rt.sum, ...names.map((k) => scope[k]));
  // leaves: digit inputs expand into one one-hot leaf per digit
  const ndig = decl.map((d) => (d && d.digits ? Math.max(1, Math.ceil(Math.log(d.digits[1] - d.digits[0] + 1) / Math.log(radix) - 1e-9)) : 1));
  const leafOf = []; let nl = 0; const leafPlain = [], leafOH = {};
  // the top digit is one-hot over the values it can take (e.g. 0..6 for [0, 99] in base 16)
  decl.forEach((d, i) => { leafOf.push(nl); if (d && d.digits) { for (let k = 0; k < ndig[i]; k++) leafOH[nl + k] = [0, k === ndig[i] - 1 ? Math.min(radix - 1, Math.floor((d.digits[1] - d.digits[0]) / radix ** k)) : radix - 1]; }
    else if (d && d.plain) leafPlain.push(nl); else if (d && d.onehot) leafOH[nl] = d.onehot; nl += ndig[i]; });
  const prog = compileSegmented((...syms) => {
    const args = decl.map((d, i) => { const s = syms[leafOf[i]];
      if (d && d.digits) return new R(syms.slice(leafOf[i], leafOf[i] + ndig[i]), radix, d.digits[0], d.digits[1]);
      const [lo, hi] = d.plain ?? d.onehot ?? d; return new E(s, lo, hi); });
    const r = user(...args); const outs = Array.isArray(r) ? r : [r];
    const syms2 = outs.map((o, i) => { let v = rt.force(o);
      if (isNum(v)) { // constant on the declared ranges: still an encrypted result (input * 0 + k; reveals nothing)
        const k = num(v); if (!Number.isInteger(k) || Math.abs(k) > HALF) throw wrapErr(`result ${i} is the constant ${k}: only integers within +-${HALF}`);
        const e = args.find((x) => x instanceof E && !(decl[args.indexOf(x)] && decl[args.indexOf(x)].plain)); const r = args.find((x) => x instanceof R);
        if (e) v = new E(e.sym.onehot ? e.sym.map(() => k) : e.sym.mul(0).add(k), k, k); else if (r) v = new E(r.digits[0].map(() => k), k, k);
        else throw new FheError(`result ${i} is the constant ${k} and there is no encrypted input`); }
      if (!(v instanceof E)) throw new FheError(`result ${i}: internal (not an encrypted value)`);
      // an input returned as is still needs one node (the key holder decrypts the server's result)
      if (['input', 'plain', 'ohinput'].includes(v.sym.op)) return v.sym.onehot ? v.sym.map((u) => u) : v.sym.add(0); return v.sym; });
    return Array.isArray(r) ? syms2 : syms2[0];
  }, { arity: nl, plainInputs: leafPlain, onehot: leafOH, maxDepth, t: T });
  void plainInputs; void onehot;
  prog.inputNames = params;
  // user columns -> leaf columns (digit inputs are split into digits on the client)
  prog.prepare = (cols) => { if (cols.length !== params.length) throw new FheError(`expected ${params.length} inputs (${params.join(', ')})`);
    const out = []; cols.forEach((c, i) => { const d = decl[i];
      if (d && d.digits) { const [lo, hi] = d.digits; const u = Int32Array.from(c, (x) => { if (!(x >= lo && x <= hi)) throw new FheError(`input ${params[i]}: ${x} outside [${lo}, ${hi}]`); return x - lo; });
        for (let k = 0; k < ndig[i]; k++) out.push(u.map((x) => Math.floor(x / radix ** k) % radix)); }
      else out.push(c); }); return out; };
  return prog;
}
module.exports = { compileJS, FheError };
