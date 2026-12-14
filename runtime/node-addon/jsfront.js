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
const { select } = require('./leveled.js');

const T = 65537, HALF = 32768, MAX_TABLE = 1025;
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
  return { code: emit(ast), params };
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
const isSym = (v) => v instanceof E || v instanceof U;
const isNum = (v) => typeof v === 'number' || typeof v === 'boolean';
const num = (v) => (typeof v === 'boolean' ? +v : v);

function makeRuntime({ wrap, maxLength }) {
  const check = (lo, hi, what) => {
    if (!wrap && (lo < -HALF || hi > HALF)) throw new FheError(`${what}: the value may lie in [${lo}, ${hi}], outside +-${HALF} (plaintext modulus ${T}), so it could wrap. Narrow the input ranges, rescale, or pass { wrap: true } for modular arithmetic`);
    return [Math.max(lo, -HALF), Math.min(hi, HALF)]; };
  const mk = (sym, lo, hi, what) => { const [a, b] = check(lo, hi, what); return new E(sym, a, b); };
  // turn a lazy U into an encrypted table lookup
  const force = (v) => {
    if (!(v instanceof U)) return v;
    const b = v.base, n = b.hi - b.lo + 1;
    if (n > MAX_TABLE) throw new FheError(`a comparison or function of an encrypted value in [${b.lo}, ${b.hi}] needs a table of ${n} entries (at most ${MAX_TABLE}). Narrow its range (input ranges, or Math.min/Math.max to clamp first)`);
    const vals = []; for (let x = b.lo; x <= b.hi; x++) { const r = num(v.f(x)); if (!Number.isInteger(r)) throw new FheError(`a function of an encrypted value gave ${r} for input ${x}: only integers can be encrypted (use Math.floor/Math.round)`); vals.push(r); }
    if (vals.every((r) => r === vals[0])) return vals[0]; // constant function: no table needed
    const lo = Math.min(...vals), hi = Math.max(...vals);
    if (vals.every((r, i) => r === b.lo + i)) return b; // identity
    return mk(b.sym.lut(b.lo, b.hi, (x) => vals[x - b.lo]), lo, hi, 'table');
  };
  // apply a plain JS operation lazily when every symbolic operand shares one base
  const lazy = (args, f) => {
    const syms = args.filter(isSym); if (!syms.length) return f(...args.map(num));
    const bases = new Set(syms.map((s) => (s instanceof U ? s.base : s)));
    if (bases.size === 1) { const base = [...bases][0];
      return new U(base, (x) => f(...args.map((a) => (a instanceof U ? a.f(x) : a instanceof E ? x : num(a))))); }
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
        const l = lazy([a, b], (x, y) => ({ '+': x + y, '-': x - y, '*': x * y })[op]); // stays lazy if one base and already lazy
        // stays a table when already lazy, or when the base is one-hot (any function of it costs no product)
        // (x * x of one small-range value also stays lazy: a later table absorbs it, and an early product would
        // widen the range past what a table can hold)
        if (l instanceof U && (a instanceof U || b instanceof U || l.base.sym.onehot || (isSym(a) && isSym(b) && l.base.hi - l.base.lo < MAX_TABLE))) return l;
        return arith(op, a, b); }
      if ((op === '/' || op === '%') && isSym(b)) throw new FheError(`dividing by an encrypted value is not supported (${op})`);
      const l = lazy([a, b], JSOP[op]); if (l !== null) return l;
      // comparisons of two different encrypted values: compare their difference (one base)
      if (['<', '<=', '>', '>=', '==', '===', '!=', '!=='].includes(op)) { const d = arith('-', a, b); return lazy([d, 0], JSOP[op]); }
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
      return h.op('+', h.op('*', cc, h.op('-', force(a), force(b))), force(b)); },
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
  for (const k of Object.getOwnPropertyNames(Math)) if (typeof Math[k] === 'function') M[k] = (...xs) => { if (!xs.some(isSym)) return Math[k](...xs); const l = lazy(xs, Math[k]); if (l !== null) return l;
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
function compileJS(fn, { inputs = {}, maxDepth = 12, maxLength, wrap = false, scope = {} } = {}) {
  const source = typeof fn === 'function' ? fn.toString() : String(fn);
  const { code, params } = rewrite(source);
  const decl = params.map((p) => { const d = inputs[p]; if (d === undefined) throw new FheError(`input ${p}: declare its range, e.g. inputs: { ${p}: [0, 100] }`); return d; });
  const plainInputs = [], onehot = {};
  decl.forEach((d, i) => { if (d && d.plain) { if (!Array.isArray(d.plain) || d.plain.length !== 2) throw new FheError(`input ${params[i]}: { plain: [lo, hi] }`); plainInputs.push(i); } else if (d && d.onehot) onehot[i] = d.onehot;
    else if (!Array.isArray(d) || d.length !== 2 || !d.every(Number.isSafeInteger) || d[0] > d[1]) throw new FheError(`input ${params[i]}: a range [lo, hi] of integers`); });
  const rt = makeRuntime({ wrap, maxLength });
  const names = Object.keys(scope).filter((k) => /^[A-Za-z_$][\w$]*$/.test(k) && !['__fhe', 'Math', 'sum'].includes(k));
  const make = new Function('__fhe', 'Math', 'sum', ...names, `"use strict"; return (${code});`); // eslint-disable-line no-new-func
  const user = make(rt.h, rt.M, rt.sum, ...names.map((k) => scope[k]));
  const prog = compileSegmented((...syms) => {
    const args = syms.map((s, i) => { const d = decl[i]; const [lo, hi] = d.plain ?? d.onehot ?? d; return new E(s, lo, hi); });
    const r = user(...args); const outs = Array.isArray(r) ? r : [r];
    const syms2 = outs.map((o, i) => { const v = rt.force(o); if (!(v instanceof E)) throw new FheError(`result ${i} does not depend on any encrypted input (it is ${v}): compute it in plain JS`); return v.sym; });
    return Array.isArray(r) ? syms2 : syms2[0];
  }, { arity: params.length, plainInputs, onehot, maxDepth });
  prog.inputNames = params;
  return prog;
}
module.exports = { compileJS, FheError };
