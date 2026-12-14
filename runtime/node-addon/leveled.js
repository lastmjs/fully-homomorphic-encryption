// Leveled compiler: write an ordinary JS function over symbolic encrypted arrays, get a plan that a server
// runs with NO secret and NO client round trip (leveled BGV: relinearization + modulus switching).
//
//   const { compileLeveled, select, LClient, LServer } = require('./leveled');
//   const plan = compileLeveled((a, b) => select(a.sub(b).lut(-7, 7, v => v > 0), a.sub(b), b.mul(3)));
//   const client = new LClient(plan);                 // key holder
//   const server = new LServer(plan, client.keys());  // evaluation keys only
//   const out = server.run(client.encrypt(A), client.encrypt(B));
//   client.decrypt(out)                               // Int32Array
//
// Values are integers mod t = 65537 (results are centered: |v| < 32768). Operations:
//   x.add(y | k)  x.sub(y | k)  x.mul(y | k)  x.neg()  x.square()
//   x.lut(lo, hi, f)   f(v) for every v in [lo, hi] (a table over a small domain; f returns an integer or boolean)
//   x.sum()            every element := the total of x (server-side; the result can be used further)
//   select(c, a, b)    c ? a : b for c in {0, 1}
// Plaintext (server-known) inputs: compileLeveled(fn, { plainInputs: [i] }); x.mul(p) with p plaintext.
// One-hot inputs (cheap logic, free-noise note 14): compileLeveled(fn, { onehot: { i: [lo, hi] } }) and
// client.encrypt(values, { onehot: [lo, hi] }) uploads one indicator array per domain value. Then
//   x.map(f)            any unary function, NO ciphertext product (a scalar combination)
//   table(x, y, f)      any binary function f(x, y) of two one-hot inputs, ONE product (lazy relin)
// and arithmetic on a one-hot input uses its value (x.map(v => v)). One-hot OUTPUTS compose further:
//   x.map(f, [lo, hi])          one-hot result over [lo, hi] (no product)
//   table(x, y, f, [lo, hi])    one-hot result over [lo, hi] (one product per output value)
//
// Depth model (levels consumed; the plan picks L = depth + 1, at most 13):
//   ciphertext product +1 (relinearize, switch); plaintext product +1; scale by |k| > 1 +1 (switch);
//   lut over n points: Paterson-Stockmeyer depth of degree n - 1; sum +1 (14 key switches add log2(N) bits);
//   add/sub/add-constant/neg: 0. A sum over a value whose padding slots may be nonzero first masks them (+1).
const path = require('path');
const n0 = require(path.join(__dirname, 'fhe31.node'));
// FHE_JSPROF=1: count and time every native call (async ones from dispatch to completion, queueing included), printed
// at exit. FHE_JSPROF=trace also keeps a timeline in globalThis.__fheTrace ([name, start ms, end ms]).
const n = !process.env.FHE_JSPROF ? n0 : (() => { const st = {}, w = {}; const tr = process.env.FHE_JSPROF === 'trace' ? (globalThis.__fheTrace = []) : null;
  process.on('exit', () => { for (const [k, v] of Object.entries(st).sort((a, b) => b[1].ms - a[1].ms)) console.error(k.padEnd(18), String(v.c).padStart(7), v.ms.toFixed(1).padStart(10), 'ms'); });
  for (const k of Object.getOwnPropertyNames(n0)) { const f = n0[k]; w[k] = typeof f !== 'function' ? f : (...a) => { const t = process.hrtime.bigint(); const r = f(...a); const v = st[k] ??= { c: 0, ms: 0 };
    v.c++; if (r && typeof r.then === 'function') return r.then((x) => { const e = process.hrtime.bigint(); v.ms += Number(e - t) / 1e6; if (tr) tr.push([k, Number(t) / 1e6, Number(e) / 1e6]); return x; });
    const e = process.hrtime.bigint(); v.ms += Number(e - t) / 1e6; if (tr) tr.push([k, Number(t) / 1e6, Number(e) / 1e6]); return r; }; }
  return w; })();
const S = 16384, MAX_LEVELS = 13;
// plaintext modulus of the plan being built (compileLeveled / compileSegmented set it for the duration of the call)
let T = 65537;
const isPrime = (p) => { if (p < 2) return false; for (let d = 2; d * d <= p; d++) if (p % d === 0) return false; return true; };
const validT = (t) => Number.isInteger(t) && t > 2 && t < 2 ** 20 && t % 32768 === 1 && isPrime(t);
/** Run f with plaintext modulus t (a prime = 1 mod 2N below 2^20: 65537, 163841, 557057, 786433, ...). */
function withT(t, f) { if (!validT(t)) throw new Error(`plaintext modulus ${t}: must be a prime = 1 mod 32768 below 2^20 (e.g. 65537, 163841, 557057)`);
  const prev = T; T = t; try { return f(); } finally { T = prev; } }

const lg = (v) => (v <= 1 ? 0 : Math.ceil(Math.log2(v)));
function psSplit(d) { let best = null;
  for (let k = 1; k <= Math.max(d, 1); k++) { const m = Math.ceil((d + 1) / k), cost = k - 1 + Math.max(m - 2, 0) + (m > 1 ? 1 : 0); if (!best || cost < best.cost) best = { k, m, cost }; }
  return best; }
function polyDepth(d) { if (d === 0) return 0; const { k, m } = psSplit(d), b = lg(k); return m === 1 ? b + 1 : Math.max(b + 1, b + lg(m - 1)) + 1; }
const lutDepth = (pts) => { let mx = 0; for (let d = 0; d < pts; d++) mx = Math.max(mx, polyDepth(d)); return mx; }; // the interpolant may have lower degree

class LSym {
  constructor(op, args, extra) { this.op = op; this.args = args; this.extra = extra; }
  #v(o) { if (o instanceof LSym) return o.#val(); if (Number.isSafeInteger(o)) return o; throw new TypeError('expected an encrypted value or a safe integer'); }
  get onehot() { return this.op === 'ohinput' || this.op === 'ohgen' || this.op === 'ohmapoh' || this.op === 'digits'; }
  #val() { if (!this.onehot) return this; if (!this.asValue) this.asValue = this.map((v) => v); return this.asValue; }
  add(o) { const t = this.#val(); o = this.#v(o); return typeof o === 'number' ? new LSym('addc', [t], o) : new LSym('add', [t, o]); }
  sub(o) { const t = this.#val(); o = this.#v(o); return typeof o === 'number' ? new LSym('addc', [t], -o) : new LSym('sub', [t, o]); }
  mul(o) { const t = this.#val(); o = this.#v(o); return typeof o === 'number' ? new LSym('scale', [t], o) : new LSym('mul', [t, o]); }
  neg() { return new LSym('scale', [this.#val()], -1); }
  square() { const t = this.#val(); return t.mul(t); }
  sum() { return new LSym('sum', [this.#val()]); }
  /** Unary function of a one-hot input: a scalar combination of its indicators (no ciphertext product). */
  map(f, out) { if (!this.onehot) throw new Error('map(f) needs a one-hot value (use lut for other values)');
    const vals = tableVals(this.extra.hi - this.extra.lo + 1, (i) => f(this.extra.lo + i));
    if (!out) return new LSym('ohmap', [this], { vals });
    const [lo, hi] = ohDomain(out); for (const v of vals) if (v < lo || v > hi) throw new Error(`map: value ${v} outside the one-hot output domain [${lo}, ${hi}]`);
    return new LSym('ohmapoh', [this], { vals, lo, hi }); }
  lut(lo, hi, f) { if (this.onehot) return this.map(f);
    // affine folding: lut over A*b + B (scales and constant adds) is a lut over b on the preimage domain, with
    // table g(v) = f(A v + B): saves the scale's level and shrinks the table (values of b outside the preimage would
    // have been outside [lo, hi] anyway)
    { let b = this, A = 1, B = 0;
      while (b.op === 'addc' || (b.op === 'scale' && b.extra !== 0)) { if (b.op === 'addc') B += A * b.extra; else A *= b.extra; b = b.args[0]; }
      if (b !== this && Number.isSafeInteger(A) && Number.isSafeInteger(B) && Math.abs(A) < 2 ** 20 && Math.abs(B) < 2 ** 40) {
        const l2 = A > 0 ? Math.ceil((lo - B) / A) : Math.ceil((hi - B) / A), h2 = A > 0 ? Math.floor((hi - B) / A) : Math.floor((lo - B) / A);
        if (h2 < l2) throw new Error('lut: no value of the operand maps into the table domain');
        return b.lut(l2, h2, (v) => f(A * v + B)); } }
    if (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi) || hi < lo || hi - lo > 1024) throw new Error('lut domain: integers lo <= hi, at most 1025 points');
    const vals = new Int32Array(hi - lo + 1);
    for (let i = 0; i < vals.length; i++) { const r = f(lo + i); const v = typeof r === 'boolean' ? +r : r; if (!Number.isSafeInteger(v)) throw new TypeError('lut: f must return integers or booleans'); vals[i] = ((v % T) + T) % T > T / 2 ? ((v % T) + T) % T - T : ((v % T) + T) % T; }
    return new LSym('lut', [this], { lo, vals });
  }
}
const select = (c, a, b) => c.mul(a.sub(b)).add(b);
const centered = (v) => { const r = ((v % T) + T) % T; return r > T / 2 ? r - T : r; };
function tableVals(len, f) { const vals = new Int32Array(len);
  for (let i = 0; i < len; i++) { const r = f(i); const v = typeof r === 'boolean' ? +r : r; if (!Number.isSafeInteger(v)) throw new TypeError('table entries must be integers or booleans'); vals[i] = centered(v); } return vals; }
/** Any binary function of two one-hot inputs: f(x, y) = sum_i [x = i] * (sum_j f(i, j) [y = j]); one ciphertext product. */
function ohDomain(d) { if (!Array.isArray(d) || d.length !== 2 || !d.every(Number.isSafeInteger) || d[1] < d[0] || d[1] - d[0] > 255 || Math.abs(d[0]) > 32768 || Math.abs(d[1]) > 32768) throw new Error('one-hot domain: [lo, hi] integers, at most 256 values'); return d; }
function table(x, y, f, out) {
  if (!(x instanceof LSym) || !(y instanceof LSym) || !x.onehot || !y.onehot) throw new Error('table(x, y, f) needs two one-hot values');
  const ka = x.extra.hi - x.extra.lo + 1, kb = y.extra.hi - y.extra.lo + 1;
  const vals = tableVals(ka * kb, (t) => f(x.extra.lo + Math.floor(t / kb), y.extra.lo + (t % kb)));
  if (!out) return new LSym('oh2', [x, y], { ka, kb, vals });
  const [lo, hi] = ohDomain(out); for (const v of vals) if (v < lo || v > hi) throw new Error(`table: value ${v} outside the one-hot output domain [${lo}, ${hi}]`);
  return new LSym('ohgen', [x, y], { ka, kb, vals, lo, hi });
}
const growth = (vals) => vals.reduce((a, v) => a + Math.abs(v), 0);
const MAP_SWITCH = 16, ROW_NOSWITCH = 1 << 10; // noise growth (sum |k|) thresholds: see lin_comb_sw and note 14

function compileLeveled(fn, opts = {}) { return withT(opts.t ?? T, () => compileLeveled1(fn, opts)); }
function compileLeveled1(fn, { arity, plainInputs = [], onehot = {}, elideRelin = 'auto' } = {}) {
  const plainSet = new Set(plainInputs);
  const oh = new Map(Object.entries(onehot).map(([k, d]) => { const i = Number(k);
    if (!Number.isInteger(i) || plainSet.has(i) || !Array.isArray(d) || d.length !== 2 || !d.every(Number.isSafeInteger) || d[1] < d[0] || d[1] - d[0] > 255) throw new Error('onehot: { index: [lo, hi] } with at most 256 values');
    return [i, { lo: d[0], hi: d[1] }]; }));
  const inputs = Array.from({ length: arity ?? fn.length }, (_, i) => Object.assign(oh.has(i) ? new LSym('ohinput', [], oh.get(i)) : new LSym(plainSet.has(i) ? 'plain' : 'input', []), { index: i }));
  for (const i of oh.keys()) if (i >= inputs.length) throw new Error('onehot index out of range');
  const ret = fn(...inputs); const multi = Array.isArray(ret); const outs = multi ? ret : [ret];
  if (!outs.length || outs.length > 256) throw new TypeError('function must return an encrypted value or an array of 1..256 of them');
  for (const o of outs) { if (!(o instanceof LSym) || o.op === 'plain') throw new TypeError('function must return encrypted values');
    if (o.onehot) throw new Error('returning a one-hot value as is: use x.map(v => v)'); }
  const out = new LSym('outs', outs); // virtual root: its args are the outputs
  // topological order (iterative)
  const topo = () => { const order = [], seen = new Set(), stack = [[out, 0]];
    while (stack.length) { const top = stack[stack.length - 1], [s, i] = top;
      if (i < s.args.length) { top[1]++; if (!seen.has(s.args[i])) stack.push([s.args[i], 0]); } else { stack.pop(); if (!seen.has(s)) { seen.add(s); order.push(s); } } }
    return order; };
  // common subexpressions: one node per (op, operands, constants), e.g. the same digit table built by several comparisons
  { const key = new Map(), ids = new Map(); let nid = 0; const idOf = (x) => { if (!ids.has(x)) ids.set(x, nid++); return ids.get(x); };
    const ex = (e) => (e === undefined ? '' : JSON.stringify(e, (k, v) => (ArrayBuffer.isView(v) ? Array.from(v) : v)));
    for (const s of topo()) { if (s === out || s.op === 'input' || s.op === 'plain' || s.op === 'ohinput') { idOf(s); continue; }
      const k = `${s.op}|${s.args.map(idOf).join(',')}|${ex(s.extra)}`; const prev = key.get(k);
      if (prev) ids.set(s, idOf(prev)); else { key.set(k, s); idOf(s); } }
    const canon = new Map(); for (const [k2, s] of key) { void k2; canon.set(ids.get(s), s); }
    const pick = (x) => canon.get(ids.get(x)) ?? x;
    for (const s of topo()) s.args = s.args.map(pick); }
  // fusion: an add tree of (encrypted x plaintext) products becomes one plaintext dot (fused accumulation, one switch)
  { const isPlain = (x) => x.op === 'plain';
    const terms = (x) => { if (x.op === 'dotp') { const k = x.args.length / 2; return x.args.slice(0, k).map((e, i) => [e, x.args[k + i]]); }
      if (x.op === 'mul' && isPlain(x.args[0]) !== isPlain(x.args[1])) return [isPlain(x.args[0]) ? [x.args[1], x.args[0]] : [x.args[0], x.args[1]]];
      return null; };
    for (const s of topo()) if (s.op === 'add') { const t0 = terms(s.args[0]), t1 = terms(s.args[1]);
      if (t0 && t1 && t0.length + t1.length <= 1024) { const all = [...t0, ...t1]; s.op = 'dotp'; s.args = [...all.map((t) => t[0]), ...all.map((t) => t[1])]; } }
    // encrypted dots: an add tree of (encrypted x encrypted) products, each used only there, becomes one lDot
    // (products accumulated unrelinearized, one relinearization and switch for the sum)
    { const nuse = new Map(); for (const x of topo()) for (const a of x.args) nuse.set(a, (nuse.get(a) ?? 0) + 1);
      const encOp = (x) => !isPlain(x) && !x.onehot;
      const eterms = (x) => { if (nuse.get(x) !== 1) return null; if (x.op === 'dote') { const k = x.args.length / 2; return x.args.slice(0, k).map((e, i) => [e, x.args[k + i]]); }
        if (x.op === 'mul' && encOp(x.args[0]) && encOp(x.args[1])) return [[x.args[0], x.args[1]]]; return null; };
      for (const s of topo()) if (s.op === 'add') { const t0 = eterms(s.args[0]), t1 = eterms(s.args[1]);
        if (t0 && t1 && t0.length + t1.length <= 1024) { const all = [...t0, ...t1]; s.op = 'dote'; s.args = [...all.map((t) => t[0]), ...all.map((t) => t[1])]; } } }
    // scalar combinations: an add/sub tree with scalar products (|k| > 1 somewhere) becomes one lin_comb (one switch)
    // terms of a linear tree (through add/sub/scale/lcomb nodes, up to 1024 terms), with whether any |k| > 1 occurs
    const lt = (x, sign, budget = { n: 1024 }) => {
      if (budget.n <= 0) return { t: [[x, sign]], big: false };
      if (x.op === 'scale' && !plainish(x.args[0])) { const r = lt(x.args[0], sign * x.extra, budget); return { t: r.t, big: r.big || Math.abs(x.extra) > 1 }; }
      if (x.op === 'lcomb') { const parts = x.args.map((e, i) => lt(e, sign * x.extra.ks[i], budget)); return { t: parts.flatMap((p) => p.t), big: true }; }
      if ((x.op === 'add' || x.op === 'sub') && !plainish(x.args[0]) && !plainish(x.args[1])) { budget.n--;
        const p = lt(x.args[0], sign, budget), q = lt(x.args[1], x.op === 'sub' ? -sign : sign, budget); return { t: [...p.t, ...q.t], big: p.big || q.big }; }
      return { t: [[x, sign]], big: false }; };
    const plainish = (x) => x.op === 'plain' || x.onehot;
    for (const s of topo()) if ((s.op === 'add' || s.op === 'sub') && !plainish(s.args[0]) && !plainish(s.args[1])) {
      const l0 = lt(s.args[0], 1), l1 = lt(s.args[1], s.op === 'sub' ? -1 : 1);
      if (!(l0.big || l1.big) || l0.t.length + l1.t.length > 1024) continue;
      const m = new Map(); for (const [e, k] of [...l0.t, ...l1.t]) m.set(e, (m.get(e) ?? 0) + k);
      const ent = [...m].filter(([, k]) => ((k % T) + T) % T !== 0); if (ent.length < 1) continue;
      s.op = 'lcomb'; s.args = ent.map((x) => x[0]); s.extra = { ks: Int32Array.from(ent, (x) => centered(x[1])), c0: 0 }; }
    // a constant added to a combination folds into its c0 (free)
    for (const s of topo()) if (s.op === 'addc' && s.args[0].op === 'lcomb') { const l = s.args[0];
      s.op = 'lcomb'; s.extra = { ks: l.extra.ks, c0: centered(l.extra.c0 + s.extra) }; s.args = l.args.slice(); } }
  const order = topo().filter((s) => s !== out);
  // depth, padding cleanliness (padding slots are zero), broadcast (sum results fill every slot)
  const info = new Map(); let usesSum = false;
  for (const s of order) {
    const a = s.args.map((x) => info.get(x)); let r;
    switch (s.op) {
      case 'input': r = { depth: 0, clean: true, bcast: false }; break;
      case 'ohinput': r = { depth: 0, clean: true, bcast: false, onehot: true }; break;
      // the indicators of a computed one-hot value share one message factor, which lin_comb keeps (scalars stay small)
      case 'ohmap': r = { depth: a[0].depth + (growth(s.extra.vals) > MAP_SWITCH ? 1 : 0), clean: true, bcast: false }; break;
      case 'ohmapoh': { let g = 0; for (let v = s.extra.lo; v <= s.extra.hi; v++) g = Math.max(g, s.extra.vals.filter((u) => u === v).length);
        s.extra.sw = g > MAP_SWITCH; r = { depth: a[0].depth + (s.extra.sw ? 1 : 0), clean: true, bcast: false, onehot: true }; break; }
      case 'oh2': case 'ohgen': { let mx = 0; for (let i = 0; i < s.extra.ka; i++) mx = Math.max(mx, growth(s.extra.vals.subarray(i * s.extra.kb, (i + 1) * s.extra.kb)));
        s.extra.rowSwitch = s.op === 'oh2' && mx > ROW_NOSWITCH; // one-hot outputs use 0/1 rows: growth <= kb <= 256
        r = { depth: Math.max(a[0].depth, a[1].depth) + (s.extra.rowSwitch ? 2 : 1), clean: true, bcast: false, onehot: s.op === 'ohgen' }; break; }
      case 'plain': r = { depth: 0, clean: true, bcast: false, plain: true }; break;
      case 'add': case 'sub': { if (a[0].plain && a[1].plain) throw new Error('both operands are plaintext: compute that in ordinary JS');
        if (a[0].plain || a[1].plain) { const e = a[0].plain ? a[1] : a[0]; if (e.bcast) throw new Error('adding a plaintext array to a total: not supported'); r = { depth: e.depth, clean: e.clean, bcast: false }; break; }
        r = { depth: Math.max(a[0].depth, a[1].depth), clean: a[0].clean && a[1].clean, bcast: a[0].bcast && a[1].bcast }; break; }
      case 'dotp': { const k = s.args.length / 2; r = { depth: Math.max(...a.slice(0, k).map((x) => x.depth)) + 1, clean: true, bcast: false }; break; }
      case 'dote': { const k = s.args.length / 2; r = { depth: Math.max(...a.map((x) => x.depth)) + 1, clean: a.slice(0, k).every((x, i) => x.clean || a[k + i].clean),
        bcast: a.every((x) => x.bcast) }; break; }
      case 'lcomb': { if (a.some((x) => x.plain)) throw new Error('internal: plaintext in lcomb'); const bc = a.every((x) => x.bcast);
        // mixed totals and arrays are fine: the server broadcasts totals per block. A constant c0 dirties the padding.
        r = { depth: Math.max(...a.map((x) => x.depth)) + 1, clean: a.every((x) => x.clean) && !s.extra.c0, bcast: bc }; break; }
      case 'mul': { if (a[0].plain && a[1].plain) throw new Error('both operands are plaintext: compute that in ordinary JS');
        const enc = a.filter((x) => !x.plain); r = { depth: Math.max(...enc.map((x) => x.depth)) + 1, clean: a[0].clean || a[1].clean, bcast: a[0].bcast && a[1].bcast }; break; }
      case 'scale': if (a[0].plain) throw new Error('plaintext input: compute that in ordinary JS');
        r = { ...a[0], depth: a[0].depth + (Math.abs(s.extra) > 1 ? 1 : 0) }; break;
      case 'addc': if (a[0].plain) throw new Error('plaintext input: compute that in ordinary JS'); r = { ...a[0], clean: a[0].clean && s.extra === 0 }; break;
      case 'lut': if (a[0].plain) throw new Error('plaintext input: compute that in ordinary JS');
        r = { depth: a[0].depth + lutDepth(s.extra.vals.length), clean: a[0].clean && s.extra.vals[0 - s.extra.lo] === 0 && s.extra.lo <= 0 && 0 - s.extra.lo < s.extra.vals.length, bcast: a[0].bcast }; break;
      case 'sum': if (a[0].plain) throw new Error('plaintext input: compute that in ordinary JS'); if (a[0].bcast) throw new Error('sum of a value that is already a total: multiply by the length instead'); usesSum = true;
        r = { depth: a[0].depth + 1 + (a[0].clean ? 0 : 1), clean: false, bcast: true, mask: !a[0].clean }; break;
      default: throw new Error('unknown op ' + s.op);
    }
    info.set(s, r);
  }
  const depth = Math.max(...order.map((s) => info.get(s).depth));
  // a larger t leaves too little room in the last 31-bit limb: results stay at level >= 2 (bgv31 t_dot test)
  let levels = Math.max(2, depth + 1 + (T > 65537 ? 1 : 0));
  // relinearization elision: a product whose value flows only through linear ops into results stays 3-part (the key
  // holder decrypts with s^2), so it needs no key switch at all. 3-part values must stay at level >= 2 (a switch into
  // the last 31-bit limb adds noise ~ t r s^2), so each such value needs levels - depth >= 2.
  { const LIN = new Set(['add', 'sub', 'scale', 'addc', 'lcomb']); const cons = new Map(order.map((s) => [s, []]));
    for (const s of order) for (const a of s.args) cons.get(a)?.push(s);
    const elig = (L) => { const ok3 = new Map();
      const lin = (c) => LIN.has(c.op) || c.op === 'dotp' || (c.op === 'mul' && c.args.some((x) => info.get(x).plain)); // part-generic kernels
      for (let i = order.length - 1; i >= 0; i--) { const s = order[i]; ok3.set(s, L - info.get(s).depth >= 2 && cons.get(s).every((c) => lin(c) && ok3.get(c))); }
      return order.filter((s) => s.op === 'mul' && !s.args.some((a) => info.get(a).plain) && ok3.get(s)); };
    let raw = elideRelin ? elig(levels) : [];
    if (elideRelin) { const more = levels + 1 <= MAX_LEVELS ? elig(levels + 1) : [];
      // one more level costs about 1/levels more per operation; a relin costs several operations' worth
      if (more.length > raw.length && (elideRelin === true || (more.length - raw.length) * 3 >= order.length / levels)) { levels++; raw = more; } }
    for (const s of order) s.raw = raw.includes(s); }
  if (levels > MAX_LEVELS) throw new Error(`program needs ${depth} levels of depth; at most ${MAX_LEVELS - 1} fit (N = 2^14, 128-bit security). Split it, or refresh through the key holder.`);
  for (const s of order) if (!['ohmap', 'ohmapoh', 'oh2', 'ohgen'].includes(s.op) && s.args.some((a) => a.onehot)) throw new Error('internal: one-hot value used directly');
  const plan = { t: T, levels, depth, usesSum, order, info, outs: out.args, multi, arity: inputs.length, plainInputs: [...plainSet], onehot: Object.fromEntries([...oh].map(([i, d]) => [i, [d.lo, d.hi]])) };
  plan.toJSON = () => { const id = new Map(order.map((s, i) => [s, i]));
    return { v: 1, kind: 'leveled', t: plan.t, inputs: inputs.length, plainInputs: [...plainSet], onehot: plan.onehot, outs: plan.outs.map((s) => id.get(s)), multi, nodes: order.map((s) => {
      const o = { op: s.op, args: s.args.map((a) => id.get(a)) };
      if (s.op === 'input' || s.op === 'plain') o.index = s.index; if (s.op === 'scale' || s.op === 'addc') o.k = s.extra;
      if (s.op === 'lut') { o.lo = s.extra.lo; o.vals = Array.from(s.extra.vals); }
      if (s.op === 'ohmap' || s.op === 'oh2') o.vals = Array.from(s.extra.vals);
      if (s.op === 'lcomb') { o.ks = Array.from(s.extra.ks); o.c0 = s.extra.c0; }
      if (s.op === 'ohmapoh' || s.op === 'ohgen') { o.vals = Array.from(s.extra.vals); o.out = [s.extra.lo, s.extra.hi]; }
      if (s.op === 'ohinput') o.index = s.index; return o; }) }; };
  return plan;
}
const ARITY = { dotp: -1, dote: -1, lcomb: -2, input: 0, plain: 0, ohinput: 0, add: 2, sub: 2, mul: 2, scale: 1, addc: 1, lut: 1, sum: 1, ohmap: 1, oh2: 2, ohmapoh: 1, ohgen: 2 };
/** Rebuild a plan from toJSON() output (untrusted input: validated, then recompiled with the same checks). */
function fromJSON(j, { maxNodes = 2000 } = {}) {
  if (!j || j.v !== 1 || j.kind !== 'leveled' || !Number.isInteger(j.inputs) || j.inputs < 1 || j.inputs > 64 || !Array.isArray(j.nodes) || j.nodes.length < 1 || j.nodes.length > maxNodes) throw new Error('bad leveled plan');
  const t = j.t ?? 65537; if (!validT(t)) throw new Error('bad plaintext modulus'); const H = (t - 1) / 2;
  const plainInputs = j.plainInputs ?? []; if (!Array.isArray(plainInputs) || !plainInputs.every((i) => Number.isInteger(i) && i >= 0 && i < j.inputs)) throw new Error('bad plainInputs');
  const onehot = j.onehot ?? {}; if (typeof onehot !== 'object' || onehot === null || Array.isArray(onehot)) throw new Error('bad onehot');
  j.nodes.forEach((nd, i) => {
    if (!nd || typeof nd !== 'object' || typeof nd.op !== 'string' || !Object.hasOwn(ARITY, nd.op) || !Array.isArray(nd.args) || !nd.args.every((a) => Number.isInteger(a) && a >= 0 && a < i)) throw new Error(`bad node ${i}`);
    if (ARITY[nd.op] >= 0 ? nd.args.length !== ARITY[nd.op] : ARITY[nd.op] === -1 ? (nd.args.length < 2 || nd.args.length % 2 || nd.args.length > 2048) : (nd.args.length < 1 || nd.args.length > 1024)) throw new Error(`bad node ${i}`);
    if (nd.op === 'lcomb' && (!(nd.c0 === undefined || (Number.isInteger(nd.c0) && Math.abs(nd.c0) <= H)) || !Array.isArray(nd.ks) || nd.ks.length !== nd.args.length || !nd.ks.every((v) => Number.isInteger(v) && Math.abs(v) <= H))) throw new Error(`bad lcomb at ${i}`);
    if ((nd.op === 'input' || nd.op === 'plain' || nd.op === 'ohinput') && (!Number.isInteger(nd.index) || nd.index < 0 || nd.index >= j.inputs || (nd.op === 'plain') !== plainInputs.includes(nd.index) || (nd.op === 'ohinput') !== Object.hasOwn(onehot, String(nd.index)))) throw new Error(`bad input node ${i}`);
    if (['ohmap', 'oh2', 'ohmapoh', 'ohgen'].includes(nd.op) && (!Array.isArray(nd.vals) || !nd.vals.every((v) => Number.isInteger(v) && Math.abs(v) <= H))) throw new Error(`bad table at ${i}`);
    if ((nd.op === 'scale' || nd.op === 'addc') && !Number.isSafeInteger(nd.k)) throw new Error(`bad constant at ${i}`);
    if (nd.op === 'lut' && (!Number.isSafeInteger(nd.lo) || !Array.isArray(nd.vals) || nd.vals.length < 1 || nd.vals.length > 1025 || !nd.vals.every((v) => Number.isInteger(v) && Math.abs(v) <= H))) throw new Error(`bad table at ${i}`);
  });
  const fn = (...ins) => { const v = [];
    for (const nd of j.nodes) { const a = (k) => v[nd.args[k]];
      switch (nd.op) {
        case 'input': case 'plain': case 'ohinput': v.push(ins[nd.index]); break;
        case 'ohmap': case 'ohmapoh': { const x = a(0); if (!x || !x.onehot || nd.vals.length !== x.extra.hi - x.extra.lo + 1) throw new Error('bad table size'); v.push(x.map((u) => nd.vals[u - x.extra.lo], nd.op === 'ohmapoh' ? nd.out : undefined)); break; }
        case 'oh2': case 'ohgen': { const x = a(0), y = a(1); if (!x || !y || !x.onehot || !y.onehot) throw new Error('bad table operands'); const kb = y.extra.hi - y.extra.lo + 1; if (nd.vals.length !== (x.extra.hi - x.extra.lo + 1) * kb) throw new Error('bad table size');
          v.push(table(x, y, (p, q) => nd.vals[(p - x.extra.lo) * kb + (q - y.extra.lo)], nd.op === 'ohgen' ? nd.out : undefined)); break; }
        case 'add': v.push(a(0).add(a(1))); break; case 'sub': v.push(a(0).sub(a(1))); break; case 'mul': v.push(a(0).mul(a(1))); break;
        case 'scale': v.push(a(0).mul(nd.k)); break; case 'addc': v.push(a(0).add(nd.k)); break;
        case 'lut': v.push(a(0).lut(nd.lo, nd.lo + nd.vals.length - 1, (x) => nd.vals[x - nd.lo])); break;
        case 'sum': v.push(a(0).sum()); break;
        case 'lcomb': { let acc = null; nd.args.forEach((_, t) => { const p = a(t).mul(nd.ks[t]); acc = acc ? acc.add(p) : p; }); v.push(nd.c0 ? acc.add(nd.c0) : acc); break; }
        case 'dote': case 'dotp': { const k = nd.args.length / 2; let acc = null; for (let t = 0; t < k; t++) { const p = a(t).mul(a(k + t)); acc = acc ? acc.add(p) : p; }
          if (k === 1) throw new Error('bad dotp'); v.push(acc); break; }
      } }
    if (j.outs === undefined) return v[v.length - 1];
    if (!Array.isArray(j.outs) || !j.outs.length || j.outs.length > 256 || !j.outs.every((i) => Number.isInteger(i) && i >= 0 && i < v.length)) throw new Error('bad outs');
    const o = j.outs.map((i) => v[i]); return j.multi ? o : (o.length === 1 ? o[0] : (() => { throw new Error('bad outs'); })()); };
  return compileLeveled(fn, { arity: j.inputs, plainInputs, onehot, t });
}
// Wire formats (little endian). Keys: [u32 jsonLen][plan JSON][u32 evkLen][evk][u32 galLen][galois]
// Run request: [u32 count] then per input: [u8 kind 0 = encrypted, 1 = plaintext Int32][u32 length]
//   kind 0: [u32 blocks] then per block [u32 len][bytes];  kind 1: length * 4 bytes.
// Run reply: [u32 length][u32 blocks] then per block [u32 len][bytes].
const u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v); return b; };
function encodeKeys(plan, keys) { const js = Buffer.from(JSON.stringify(plan.toJSON())); const g = keys.galois ?? Buffer.alloc(0);
  const fl = (keys.masked ? 1 : 0) | (keys.packW ? 2 : 0);
  return Buffer.concat([u32(js.length), js, u32(keys.evk.length), keys.evk, u32(g.length), g, ...(fl ? [Buffer.from([fl])] : []), ...(keys.packW ? [u32(keys.packW)] : [])]); }
function reader(buf) { let o = 0; return { u8() { if (o + 1 > buf.length) throw new Error('short body'); return buf[o++]; },
  u32() { if (o + 4 > buf.length) throw new Error('short body'); const v = buf.readUInt32LE(o); o += 4; return v; },
  bytes(n) { if (o + n > buf.length) throw new Error('short body'); const b = buf.subarray(o, o + n); o += n; return b; }, done: () => o === buf.length }; }
function decodeKeys(buf, opts) { const r = reader(buf); const jl = r.u32(); if (jl > 1 << 20) throw new Error('plan too large');
  const plan = fromJSON(JSON.parse(r.bytes(jl).toString()), opts); const evk = r.bytes(r.u32()); const galois = r.bytes(r.u32());
  let masked = false, packW = 0; if (!r.done()) { const fl = r.u8(); if (!fl || fl > 3) throw new Error('bad key flags'); masked = !!(fl & 1);
    if (fl & 2) { packW = r.u32(); if (packW !== packLayout(plan).W || !packW) throw new Error('bad packing width'); } }
  if (!r.done()) throw new Error('trailing bytes'); return { plan, keys: { levels: plan.levels, masked, packW, evk, galois: galois.length ? galois : null } }; }
// w-bit packing of non-negative integers (masked inputs: log2(B) bits per one-hot value, log2(t) per plain value)
function packBits(a, w) { const out = Buffer.alloc(Math.ceil((a.length * w) / 8)); let bit = 0;
  for (let i = 0; i < a.length; i++) { const v = a[i]; for (let b = 0; b < w; b++, bit++) if ((v >>> b) & 1) out[bit >> 3] |= 1 << (bit & 7); } return out; }
function unpackBits(buf, len, w) { const a = new Int32Array(len); let bit = 0;
  for (let i = 0; i < len; i++) { let v = 0; for (let b = 0; b < w; b++, bit++) v |= ((buf[bit >> 3] >> (bit & 7)) & 1) << b; a[i] = v; } return a; }
const bitsFor = (m) => (m <= 1 ? 0 : Math.ceil(Math.log2(m)));
/** The offline half of a masked input (LClient.mask().offline) for the wire: [16-byte id][one input as in encodeRun]. */
function encodeMask(off) { return Buffer.concat([Buffer.from(off.id, 'hex'), encodeRun({ plainInputs: [] }, [off]).subarray(4)]); }
function decodeMask(buf, maxElems = 1 << 24) { if (buf.length < 17) throw new Error('short mask'); const id = buf.subarray(0, 16).toString('hex');
  const off = decodeRun(Buffer.concat([u32(1), buf.subarray(16)]), maxElems)[0]; if (off instanceof Int32Array) throw new Error('bad mask'); off.id = id; off.masked = true; return off; }
// kind 3 = a stored input, by name: [u16 nameLen][name] (the server resolves it to a stored kind 0/2 input)
function encodeRun(plan, inputs) { const plain = new Set(plan.plainInputs); const parts = [u32(inputs.length)];
  inputs.forEach((x, i) => {
    // kind 6 = packed bundle (LClient.encryptPacked): [u32 len][u32 bytes][ciphertext]; the plaintext inputs follow as kind 1
    if (x && x.packedBundle) { parts.push(Buffer.from([6]), u32(x.length), u32(x.blocks[0].length), x.blocks[0]); return; }
    // kind 7 = masked packed run: [u32 len][16-byte mask id][u32 count] then per input [u32 index][u32 k (0: plain)][s bit-packed]
    if (x && x.packedMasked) { const T = plan.t ?? 65537; const ks = Object.keys(x.s).map(Number); parts.push(Buffer.from([7]), u32(x.length), Buffer.from(x.id, 'hex'), u32(ks.length));
      for (const i of ks) { const d = plan.onehot && plan.onehot[i], k = d ? d[1] - d[0] + 1 : 0; parts.push(u32(i), u32(k), k ? packBits(x.s[i], bitsFor(k)) : packBits(Int32Array.from(x.s[i], (v) => (v < 0 ? v + T : v)), bitsFor(T))); } return; }
    if (x instanceof Int32Array && inputs[0] && (inputs[0].packedBundle || inputs[0].packedMasked)) { parts.push(Buffer.from([1]), u32(x.length), Buffer.from(x.buffer, x.byteOffset, x.byteLength)); return; }
    // kind 5 = masked: [u32 len][16-byte mask id][u8 onehot?][i32 lo, u32 k if onehot][s bit-packed: log2 k or log2 t bits]
    if (x && x.masked && x.s) { const T = plan.t ?? 65537; const oh = !!x.onehot; const hdr = [Buffer.from([5]), u32(x.length), Buffer.from(x.id, 'hex'), Buffer.from([oh ? 1 : 0])];
      if (oh) { const lo = Buffer.alloc(4); lo.writeInt32LE(x.onehot.lo); hdr.push(lo, u32(x.onehot.k)); parts.push(...hdr, packBits(x.s, bitsFor(x.onehot.k))); }
      else parts.push(...hdr, packBits(Int32Array.from(x.s, (v) => (v < 0 ? v + T : v)), bitsFor(T))); return; }
    if (x && typeof x.stored === 'string') { const nm = Buffer.from(x.stored); const l = Buffer.alloc(2); l.writeUInt16LE(nm.length); parts.push(Buffer.from([3]), l, nm); return; }
    if (x && x.onehot) { const lo = Buffer.alloc(4); lo.writeInt32LE(x.onehot.lo); const compact = x.parts.length === x.onehot.k - 1;
      parts.push(Buffer.from([compact ? 4 : 2]), u32(x.length), lo); if (compact) parts.push(u32(x.onehot.k)); parts.push(u32(x.parts.length));
      for (const p of x.parts) { parts.push(u32(p.blocks.length)); for (const b of p.blocks) parts.push(u32(b.length), b); } return; }
    if (plain.has(i)) { const a = Int32Array.from(x); parts.push(Buffer.from([1]), u32(a.length), Buffer.from(a.buffer, a.byteOffset, a.byteLength)); }
    else { parts.push(Buffer.from([0]), u32(x.length), u32(x.blocks.length)); for (const b of x.blocks) parts.push(u32(b.length), b); } });
  return Buffer.concat(parts); }
function decodeRun(buf, maxElems = 1 << 24, resolve = null, maskT = 65537) { const r = reader(buf); const k = r.u32(); if (k > 64) throw new Error('too many inputs'); const ins = [];
  for (let i = 0; i < k; i++) { const kind = r.u8();
    if (kind === 3) { if (!resolve) throw new Error('stored inputs are not available here'); const nl = r.u8() | (r.u8() << 8); const name = r.bytes(nl).toString();
      const one = decodeRun(Buffer.concat([u32(1), resolve(name)]), maxElems, null); ins.push(one[0]); continue; }
    const len = r.u32(); if (len < 1 || len > maxElems) throw new Error('bad length');
    if (kind === 7) { if (i !== 0) throw new Error('a masked packed input must come first'); const id = r.bytes(16).toString('hex'), cnt = r.u32(); if (cnt > 64) throw new Error('too many inputs'); const sv = {};
      for (let z = 0; z < cnt; z++) { const ix = r.u32(), k = r.u32(); if (ix > 64 || k > 256 || sv[ix]) throw new Error('bad masked packed input');
        if (k) { const w = bitsFor(k); sv[ix] = unpackBits(r.bytes(Math.ceil((len * w) / 8)), len, w); }
        else { const T = maskT, w = bitsFor(T), H = (T - 1) / 2, a = unpackBits(r.bytes(Math.ceil((len * w) / 8)), len, w); for (let j = 0; j < len; j++) { if (a[j] >= T) throw new Error('masked value out of range'); if (a[j] > H) a[j] -= T; } sv[ix] = a; } }
      ins.push({ packedMasked: true, id, length: len, s: sv }); continue; }
    if (kind === 6) { if (i !== 0) throw new Error('a packed bundle must come first'); ins.push({ packedBundle: true, length: len, blocks: [r.bytes(r.u32())] }); continue; }
    if (kind === 5) { const id = r.bytes(16).toString('hex'), oh = r.u8(); if (oh > 1) throw new Error('bad masked input');
      if (oh) { const lo = r.u32() | 0, k = r.u32(); if (k < 1 || k > 256) throw new Error('bad one-hot size'); const w = bitsFor(k);
        const s = unpackBits(r.bytes(Math.ceil((len * w) / 8)), len, w); if (s.some((v) => v >= k)) throw new Error('masked value out of range');
        ins.push({ length: len, masked: true, id, onehot: { lo, k }, s }); }
      else { const T = maskT, w = bitsFor(T), s = unpackBits(r.bytes(Math.ceil((len * w) / 8)), len, w); const H = (T - 1) / 2;
        for (let j = 0; j < len; j++) { if (s[j] >= T) throw new Error('masked value out of range'); if (s[j] > H) s[j] -= T; } ins.push({ length: len, masked: true, id, s }); }
      continue; }
    if (kind === 1) { const b = r.bytes(len * 4); const a = new Int32Array(len); for (let j = 0; j < len; j++) a[j] = b.readInt32LE(4 * j); ins.push(a); }
    else if (kind === 2 || kind === 4) { const lo = r.u32() | 0, k = kind === 4 ? r.u32() : null, np = r.u32(); const kk = k ?? np;
      if (kk < 1 || kk > 256 || (kind === 4 && (kk < 2 || np !== kk - 1))) throw new Error('bad one-hot size'); const parts = [];
      for (let t = 0; t < np; t++) { const nb = r.u32(); if (nb !== Math.ceil(len / S)) throw new Error('bad block count'); const blocks = []; for (let j = 0; j < nb; j++) blocks.push(r.bytes(r.u32())); parts.push({ length: len, blocks }); }
      ins.push({ length: len, onehot: { lo, k: kk }, parts }); }
    else if (kind === 0) { const nb = r.u32(); if (nb !== Math.ceil(len / S)) throw new Error('bad block count'); const blocks = []; for (let j = 0; j < nb; j++) blocks.push(r.bytes(r.u32())); ins.push({ length: len, blocks }); }
    else throw new Error('bad input kind'); }
  if (!r.done()) throw new Error('trailing bytes'); return ins; }
/** One input (encrypted, or one-hot encrypted) as bytes, for storing with PUT /leveled/col/<name>. */
function encodeInput(x) { if (!x || !(x.onehot || x.blocks)) throw new Error('encodeInput: an encrypted input'); return encodeRun({ plainInputs: [] }, [x]).subarray(4); }
/** Validates a stored input's structure (not its ciphertexts: those are checked when a plan uses them). */
function checkInput(buf, maxElems) { const v = decodeRun(Buffer.concat([u32(1), buf]), maxElems, null)[0]; if (!v.onehot && !v.blocks) throw new Error('stored inputs must be encrypted'); return v; }
function encodeOut(out) { if (Array.isArray(out)) return Buffer.concat([u32(0xffffffff), u32(out.length), ...out.map((o) => { const b = encodeOut(o); return Buffer.concat([u32(b.length), b]); })]);
  const parts = [u32((out.length | (out.packed ? 0x80000000 : 0)) >>> 0), u32(out.blocks.length)]; for (const b of out.blocks) parts.push(u32(b.length), b); return Buffer.concat(parts); }
function decodeOut(buf) { if (buf.length >= 4 && buf.readUInt32LE(0) === 0xffffffff) { const r = reader(buf); r.u32(); const k = r.u32(); if (k < 1 || k > 256) throw new Error('bad reply');
    const outs = []; for (let i = 0; i < k; i++) outs.push(decodeOut(r.bytes(r.u32()))); if (!r.done()) throw new Error('trailing bytes'); return outs; }
  const r = reader(buf); const lw = r.u32(), packed = lw >= 0x80000000, length = lw & 0x7fffffff, nb = r.u32(); if (nb !== Math.ceil(length / S)) throw new Error('bad reply');
  const blocks = []; for (let j = 0; j < nb; j++) blocks.push(r.bytes(r.u32())); if (!r.done()) throw new Error('trailing bytes'); const o = { length, blocks }; if (packed) o.packed = true; return o; }

// Uniform integers in [0, m) from the OS CSPRNG (rejection sampling, no modulo bias).
function randBelow(len, m) { const out = new Int32Array(len), lim = Math.floor(2 ** 32 / m) * m, buf = new Uint32Array(Math.max(64, len + (len >> 2)));
  let k = 0, j = buf.length; while (k < len) { if (j === buf.length) { crypto.randomFillSync(buf); j = 0; } const x = buf[j++]; if (x < lim) out[k++] = x % m; } return out; }
const crypto = require('crypto');

// Small-batch packing: every encrypted input part of a run (one-hot parts compact, k - 1 of them) in one ciphertext,
// part c at rotation positions [c W, c W + n) (n <= W rows); the server rotates each part to positions [0, n).
function packLayout(plan) { const plain = new Set(plan.plainInputs), cols = [];
  for (let i = 0; i < plan.arity; i++) { if (plain.has(i)) continue; const d = plan.onehot[i];
    if (d) { const k = d[1] - d[0] + 1; for (let p = 0; p < (k >= 2 ? k - 1 : 1); p++) cols.push({ input: i, part: p }); } else cols.push({ input: i, part: 0 }); }
  const W = cols.length ? 2 ** Math.floor(Math.log2(S / 2 / cols.length)) : 0; return { cols, W }; }
// baby-step/giant-step: part c = i b + j is the giant rotation by i b W followed by the baby rotation by j W
const bsgs = (C) => { const b = Math.max(1, Math.ceil(Math.sqrt(C))); return { b, G: Math.ceil(C / b) }; };
const packElements = (C, W) => { const { b, G } = bsgs(C); const gs = [];
  for (let j = 1; j < Math.min(b, C); j++) gs.push(rotEl(j * W)); for (let i = 1; i < G; i++) gs.push(rotEl(i * b * W)); return Uint32Array.from(gs); };
const rotEl = (k) => { let g = 1; for (let i = 0; i < k % (S / 2); i++) g = (g * 3) % (2 * S); return g; };
let ORBIT = null; const orbit = (ctx) => (ORBIT ??= n.lSlotOrbit(ctx));

class LClient {
  /** masked: inputs may be uploaded as offline masks + a small online part (see mask / maskedInput); the context then has
   *  one more level, used by the server's one-hot shift. */
  constructor(plan, { masked = false, packed = false } = {}) { this.plan = plan; this.masked = !!masked; this.packed = !!packed;
    if (this.packed && plan.usesSum) throw new Error('packed uploads: not with slot sums');
    this.spare = (this.masked ? 1 : 0) + (this.packed ? 1 : 0);
    if (plan.levels + this.spare > MAX_LEVELS) throw new Error(`masked and packed uploads need a spare level each: this plan uses ${plan.levels} of ${MAX_LEVELS} (the 128-bit security budget at N = 2^14)`); this.ctx = n.lContext(plan.levels + this.spare, false, plan.t ?? 65537); }
  keys() { const k = { levels: this.plan.levels, masked: this.masked, evk: n.lEvk(this.ctx), galois: this.plan.usesSum ? n.lGaloisKeys(this.ctx) : null };
    if (this.packed) { const { cols, W } = packLayout(this.plan); this.packW = W; k.packW = W;
      if (cols.length > 1) k.galois = n.lGaloisKeysFor(this.ctx, packElements(cols.length, W)); }
    return k; }
  /** Rows per packed run (0: packing off). */
  packRows() { return this.packed ? packLayout(this.plan).W : 0; }
  /** One small run (n <= packRows() rows) as one ciphertext: returns the argument list for the server's run (a bundle,
   *  then the plaintext inputs). Decrypt its results with decrypt as usual. */
  /** Offline half of a masked packed run of `length` rows (both { masked, packed }): one ciphertext of random
   *  values laid out like encryptPacked. Send `offline` with storeMask; keep `secret` for maskedPackedInput. */
  async maskPacked(length) { if (!this.masked || !this.packed) throw new Error('maskPacked: make the client with { masked: true, packed: true }');
    const { plan } = this, { cols, W } = packLayout(plan); if (!(length >= 1 && length <= W)) throw new Error(`packed runs hold 1..${W} rows`);
    const T = plan.t ?? 65537, H = (T - 1) / 2, r = {}, o = orbit(this.ctx), m = new Int32Array(S);
    for (const { input } of cols) { if (r[input]) continue; const d = plan.onehot[input];
      r[input] = d ? randBelow(length, d[1] - d[0] + 1) : Int32Array.from(randBelow(length, T), (v) => (v > H ? v - T : v)); }
    cols.forEach(({ input, part }, c) => { const d = plan.onehot[input], ri = r[input]; for (let z = 0; z < length; z++) m[o[c * W + z]] = d ? +(ri[z] === part) : ri[z]; });
    const id = crypto.randomBytes(16).toString('hex');
    return { secret: { id, length, packed: true, r, used: false }, offline: { packedBundle: true, masked: true, id, length, blocks: [await n.lEncryptBytesAsync(this.ctx, m)] } }; }
  /** Online half: the run's inputs blinded by a packed mask (log2 k bits per one-hot value, log2 t per value). */
  maskedPackedInput(args, secret) { if (secret.used) throw new Error('mask already used (a mask must never be reused)'); if (!secret.packed) throw new Error('not a packed mask');
    const { plan } = this, T = plan.t ?? 65537, H = (T - 1) / 2; if (args.length !== plan.arity) throw new Error(`expected ${plan.arity} inputs`); const s = {};
    for (const i of Object.keys(secret.r).map(Number)) { const a = args[i], r = secret.r[i], d = plan.onehot[i]; if (a.length !== secret.length) throw new Error('masked input length differs from the mask');
      const v = new Int32Array(a.length);
      for (let z = 0; z < a.length; z++) { if (d) { if (a[z] < d[0] || a[z] > d[1]) throw new Error(`one-hot value ${a[z]} outside [${d[0]}, ${d[1]}]`); const k = d[1] - d[0] + 1; v[z] = (((a[z] - d[0] - r[z]) % k) + k) % k; }
        else { let w = (a[z] - r[z]) % T; if (w > H) w -= T; else if (w < -H) w += T; v[z] = w; } }
      s[i] = v; }
    secret.used = true; return [{ packedMasked: true, id: secret.id, length: secret.length, s }, ...plan.plainInputs.map((i) => Int32Array.from(args[i]))]; }
  async encryptPacked(...args) { if (!this.packed) throw new Error('encryptPacked: make the client with { packed: true }');
    const { plan } = this; if (args.length !== plan.arity) throw new Error(`expected ${plan.arity} inputs`); const { cols, W } = packLayout(plan);
    const len = args[0].length; if (!(len >= 1 && len <= W)) throw new Error(`packed runs hold 1..${W} rows`); const o = orbit(this.ctx), m = new Int32Array(S);
    cols.forEach(({ input, part }, c) => { const a = args[input]; if (a.length !== len) throw new Error('all inputs must have the same length'); const d = plan.onehot[input];
      for (let r = 0; r < len; r++) { const v = a[r]; if (d && (v < d[0] || v > d[1])) throw new Error(`one-hot value ${v} outside [${d[0]}, ${d[1]}]`); m[o[c * W + r]] = d ? +(v === d[0] + part) : v; } });
    const bundle = { packedBundle: true, length: len, blocks: [await n.lEncryptBytesAsync(this.ctx, m)] };
    return [bundle, ...plan.plainInputs.map((i) => Int32Array.from(args[i]))]; }
  /** Offline half of a masked upload, for one input of `length` values (one-hot over [lo, hi] or plain): a random r,
   *  encrypted now (send `offline` to the server ahead of time; keep `secret`). Each mask is good for exactly one input. */
  async mask(length, { onehot } = {}) {
    if (!this.masked) throw new Error('mask: make the client with { masked: true }');
    const id = crypto.randomBytes(16).toString('hex'), T = this.plan.t ?? 65537, H = (T - 1) / 2;
    if (onehot) { const [lo, hi] = onehot, B = hi - lo + 1; const r = randBelow(length, B);
      const offline = await this.encryptAsync(Int32Array.from(r, (v) => v + lo), { onehot }); offline.id = id; offline.masked = true;
      return { secret: { id, length, onehot: [lo, hi], r, used: false }, offline }; }
    const r = Int32Array.from(randBelow(length, T), (v) => (v > H ? v - T : v)); // uniform mod t, centered
    const offline = await this.encryptAsync(r); offline.id = id; offline.masked = true;
    return { secret: { id, length, onehot: null, r, used: false }, offline }; }
  /** Online half: the values blinded by the mask (one-hot: (x - lo - r) mod B, log2(B) bits each; plain: x - r mod t).
   *  Uniformly random to anyone without r. Throws on a second use of the same mask. */
  maskedInput(arr, secret) {
    if (secret.used) throw new Error('mask already used (a mask must never be reused)'); const a = Int32Array.from(arr);
    if (a.length !== secret.length) throw new Error('masked input length differs from the mask');
    const T = this.plan.t ?? 65537, H = (T - 1) / 2, r = secret.r, s = new Int32Array(a.length);
    if (secret.onehot) { const [lo, hi] = secret.onehot, B = hi - lo + 1;
      for (let i = 0; i < a.length; i++) { const v = a[i]; if (v < lo || v > hi) throw new Error(`one-hot value ${v} outside [${lo}, ${hi}]`); s[i] = (((v - lo - r[i]) % B) + B) % B; } }
    else for (let i = 0; i < a.length; i++) { let v = (a[i] - r[i]) % T; if (v > H) v -= T; else if (v < -H) v += T; s[i] = v; }
    secret.used = true; return { length: a.length, masked: true, id: secret.id, onehot: secret.onehot ? { lo: secret.onehot[0], k: secret.onehot[1] - secret.onehot[0] + 1 } : undefined, s }; }
  encrypt(arr, { onehot } = {}) {
    if (onehot) { const [lo, hi] = onehot; const a = arr instanceof Int32Array ? arr : Int32Array.from(arr), len = a.length;
      for (let i = 0; i < len; i++) { const v = a[i]; if (v < lo || v > hi) throw new Error(`one-hot value ${v} outside [${lo}, ${hi}]`); }
      const ind = new Int32Array(len); const parts = [];
      for (let t = lo; t <= (hi > lo ? hi - 1 : hi); t++) { for (let i = 0; i < len; i++) ind[i] = a[i] === t ? 1 : 0; parts.push(this.encrypt(ind)); }
      return { length: len, onehot: { lo, k: hi - lo + 1 }, parts }; }
    const a = Int32Array.from(arr); const blocks = [];
    for (let o = 0; o < Math.max(a.length, 1); o += S) blocks.push(n.lSerialize(n.lEncrypt(this.ctx, a.subarray(o, Math.min(o + S, a.length)))));
    return { length: a.length, blocks }; }
  /** Same as encrypt, on the libuv pool (one job per block and per one-hot part): Promise of the same shape. */
  async encryptAsync(arr, { onehot } = {}) {
    if (onehot) { const [lo, hi] = onehot; const a = arr instanceof Int32Array ? arr : Int32Array.from(arr), len = a.length;
      for (let i = 0; i < len; i++) { const v = a[i]; if (v < lo || v > hi) throw new Error(`one-hot value ${v} outside [${lo}, ${hi}]`); }
      // indicator arrays in one pass (the last value's is implicit: 1 - the sum of the others)
      const np = hi > lo ? hi - lo : 1, inds = Array.from({ length: np }, () => new Int32Array(len));
      for (let i = 0; i < len; i++) { const t = a[i] - lo; if (t < np) inds[t][i] = 1; }
      const parts = inds.map((ind) => this.encryptAsync(ind));
      return { length: len, onehot: { lo, k: hi - lo + 1 }, parts: await Promise.all(parts) }; }
    const a = Int32Array.from(arr); const blocks = [];
    for (let o = 0; o < Math.max(a.length, 1); o += S) blocks.push(n.lEncryptBytesAsync(this.ctx, a.slice(o, Math.min(o + S, a.length))));
    return { length: a.length, blocks: await Promise.all(blocks) }; }
  decrypt(enc) { if (Array.isArray(enc)) return enc.map((e) => this.decrypt(e));
    if (enc.packed) { const all = n.lDecrypt(this.ctx, n.lDeserialize(this.ctx, enc.blocks[0]), S), o = orbit(this.ctx); return Int32Array.from({ length: enc.length }, (_, r) => all[o[r]]); }
    const out = new Int32Array(enc.length);
    enc.blocks.forEach((b, i) => { const len = Math.min(S, enc.length - i * S); if (len > 0) out.set(n.lDecrypt(this.ctx, n.lDeserialize(this.ctx, b), len), i * S); }); return out; }
}

class LServer {
  constructor(plan, keys) {
    if (keys.levels !== plan.levels) throw new Error('keys were made for a different plan depth');
    this.masked = !!keys.masked; this.masks = new Map(); this.usedMasks = new Set(); this.packW = keys.packW ?? 0;
    // masked and packed inputs spend one extra level (a plaintext product or a key switch's noise), switched away on arrival
    this.spare = (this.masked ? 1 : 0) + (this.packW > 0 ? 1 : 0); this.top = plan.levels + this.spare;
    this.plan = plan; this.ctx = n.lContext(this.top, true, plan.t ?? 65537); this.evk = n.lLoadEvk(this.ctx, keys.evk);
    this.gk = keys.galois && (plan.usesSum || this.packW) ? n.lLoadGaloisKeys(this.ctx, keys.galois) : null;
    this.full = new Map();
  }
  // Heavy native calls are yielded in batches ([[name, ...args], ...]); a driver answers them synchronously (run) or on
  // the libuv pool (runAsync: a batch runs concurrently, and so do independent nodes).
  // sum_p [x = p] * (sum_q vals[p][q] [y = q]) for block i: one lazy-relin dot
  *#dotTable(xo, yo, i, ka, kb, vals, rowSwitch) { const c = this.ctx, xs = [], gs = [], need = [];
    for (let p = 0; p < ka; p++) { const row = vals.subarray(p * kb, (p + 1) * kb); if (!row.some((v) => v !== 0)) continue;
      const nz = []; for (let q = 0; q < kb; q++) if (row[q] !== 0) nz.push(q);
      xs.push(xo[p][i]); if (nz.length === 1 && row[nz[0]] === 1) { gs.push(yo[nz[0]][i]); continue; } // a lone 1 is the indicator itself
      // the indicators sum to 1: row = m + (row - m) for the most common entry m (fewer terms, e.g. comparison rows)
      const cnt = new Map(); for (const v of row) cnt.set(v, (cnt.get(v) ?? 0) + 1); let m = 0; for (const [v, k] of cnt) if (k > (cnt.get(m) ?? 0)) m = v;
      const r2 = m ? Int32Array.from(row, (v) => v - m) : row; const nz2 = []; for (let q = 0; q < kb; q++) if (r2[q] !== 0) nz2.push(q);
      // (a constant row stays a combination of the indicators: a trivial ciphertext would carry factor 1, not the
      // indicators' common factor, and products with different factors cannot be combined cheaply later)
      if (!nz2.length) { need.push([gs.length, ['lLinComb', c, yo.map((q) => q[i]), row, 0, rowSwitch]]); gs.push(null); continue; }
      need.push([gs.length, ['lLinComb', c, nz2.map((q) => yo[q][i]), Int32Array.from(nz2, (q) => r2[q]), m, rowSwitch]]); gs.push(null); }
    if (!xs.length) return n.lModSwitch(c, n.lMulScalar(c, xo[0][i], 0)); // f == 0 everywhere (same level as a product)
    const got = yield need.map((x) => x[1]); need.forEach(([k], j) => { gs[k] = got[j]; });
    return (yield [['lDot', c, xs, gs, this.evk]])[0]; }
  // several sub-generators (e.g. one per block) advanced in lockstep, so their batches merge
  *#all(gens) { const out = new Array(gens.length); let live = gens.map((g, i) => ({ g, i, next: g.next() }));
    while (live.length) { const ask = [], who = [];
      for (const L of live) { if (L.next.done) { out[L.i] = L.next.value; continue } for (const op of L.next.value) { ask.push(op); who.push(L); } }
      live = live.filter((L) => !L.next.done); if (!live.length) break;
      const got = ask.length ? yield ask : []; const per = new Map(live.map((L) => [L, []])); who.forEach((L, k) => per.get(L).push(got[k]));
      for (const L of live) L.next = L.g.next(per.get(L)); }
    return out; }
  /** Store the offline half of a masked input (deserialized now, off the online path). One use each. */
  // switched down to the plan's top level (inputs arrive at most `spare` levels above it)
  // with its factor kept: every input reaches the plan's level with factor 1 (as fresh inputs do without spare levels),
  // whatever path it took (rotated, shifted, blinded); plaintext and ciphertext products then agree on factors.
  #down(x) { return n.lInfo(x).level > this.plan.levels ? n.lModSwitchKeep(this.ctx, x, this.plan.levels, false) : x; }
  storeMask(off) { if (!this.masked) throw new Error('storeMask: keys were not made for masked inputs');
    if (this.masks.size >= (this.maxMasks ?? 64)) throw new Error('too many unused masks stored');
    if (typeof off.id !== 'string' || this.masks.has(off.id) || this.usedMasks.has(off.id)) throw new Error('mask id missing or already seen');
    const top = this.top, des = (b) => { const x = n.lDeserialize(this.ctx, b); if (n.lInfo(x).level !== top) throw new Error('mask must be a fresh encryption'); return x; };
    const nb = Math.ceil(off.length / S);
    if (off.packedBundle) { const { W } = packLayout(this.plan); if (!this.packW || !(off.length >= 1 && off.length <= W) || off.blocks.length !== 1) throw new Error('bad packed mask');
      this.masks.set(off.id, { length: off.length, packed: true, x: des(off.blocks[0]) }); return; }
    if (off.onehot) { const { lo, k } = off.onehot; if (!(off.parts.length === k || (k >= 2 && off.parts.length === k - 1))) throw new Error('bad one-hot mask');
      const parts = off.parts.map((p) => { if (p.blocks.length !== nb) throw new Error('mask block count'); return p.blocks.map(des); });
      if (parts.length === k - 1) parts.push(Array.from({ length: nb }, (_, i) => n.lLinComb(this.ctx, parts.map((p) => p[i]), new Int32Array(parts.length).fill(-1), 1, false)));
      this.masks.set(off.id, { length: off.length, onehot: { lo, k }, parts }); }
    else { if (off.blocks.length !== nb) throw new Error('mask block count'); this.masks.set(off.id, { length: off.length, blocks: off.blocks.map(des) }); } }
  #takeMask(e, nb, onehot) { const m = this.masks.get(e.id); if (!m) throw new Error('unknown or already used mask');
    this.masks.delete(e.id); this.usedMasks.add(e.id);
    if (e.packedMasked) { if (!m.packed || m.length !== e.length) throw new Error('masked input does not match its mask'); return m; }
    if (m.packed) throw new Error('mask kind does not match the input');
    if (m.length !== e.length || Math.ceil(m.length / S) !== nb || !e.s || e.s.length !== e.length) throw new Error('masked input does not match its mask');
    if (!!onehot !== !!m.onehot || (onehot && (m.onehot.lo !== onehot[0] || m.onehot.k !== onehot[1] - onehot[0] + 1))) throw new Error('mask kind does not match the input');
    return m; }
  // one-hot of x = r + s (mod B): [x = j] = sum_k [r = k] [s = j - k]; the plaintext products use the extra level
  *#unmaskOh(m, e, nb) { const c = this.ctx, B = m.onehot.k, out = Array.from({ length: B }, () => new Array(nb));
    const got = yield Array.from({ length: nb }, (_, i) => ['lShiftOneHot', c, m.parts.map((p) => p[i]), e.s.slice(i * S, Math.min((i + 1) * S, e.length))]);
    got.forEach((xs, i) => xs.forEach((x, j) => { out[j][i] = this.#down(x); })); return out; }
  #const(v) { if (!this.full.has(v)) this.full.set(v, new Int32Array(S).fill(v)); return this.full.get(v); }
  // a packed bundle: rotate each part to positions [0, n); returns the ordinary argument list (parts pre-parsed)
  // every part of a packed ciphertext x rotated to positions [0, n): baby-step/giant-step with hoisting (giant rotations
  // of x without a switch, then hoisted baby rotations of each with the merged switch); all parts come out one level
  // below x (the key switches' noise goes with that level). Work is split into chunks for the pool.
  // sw = false keeps the parts at x's level. Outputs keep x's factor either way.
  *#rotParts(x, sw = true) { const { plan } = this, c = this.ctx, { cols, W } = packLayout(plan); const C = cols.length, { b: bb, G } = bsgs(C);
    const giants = G > 1 ? [x, ...(yield [['lRotateHoisted', c, x, this.gk, Uint32Array.from({ length: G - 1 }, (_, i) => rotEl((i + 1) * bb * W)), false]])[0]] : [x];
    const jobs = []; giants.forEach((X, i) => { const js = []; for (let j = 1; j < bb && i * bb + j < C; j++) js.push(j);
      const per = Math.max(1, Math.ceil(js.length / Math.max(1, Math.floor(+(process.env.UV_THREADPOOL_SIZE || 4) / G) || 1)));
      for (let z = 0; z < js.length; z += per) jobs.push({ i, js: js.slice(z, z + per), op: ['lRotateHoisted', c, X, this.gk, Uint32Array.from(js.slice(z, z + per), (j) => rotEl(j * W)), sw] }); });
    const res = jobs.length ? yield jobs.map((q) => q.op) : []; const parts = new Array(C);
    giants.forEach((X, i) => { parts[i * bb] = sw ? n.lModSwitchKeep(c, X, n.lInfo(X).level - 1, false) : X; }); jobs.forEach((q, z) => q.js.forEach((j, u) => { parts[q.i * bb + j] = res[z][u]; }));
    return parts; }
  #packPlain(args, len) { const { plan } = this, out = new Array(plan.arity), o = orbit(this.ctx);
    if (args.length !== 1 + plan.plainInputs.length) throw new Error(`expected a bundle and ${plan.plainInputs.length} plaintext inputs`);
    plan.plainInputs.forEach((i, z) => { const p = Int32Array.from(args[1 + z]); if (p.length !== len) throw new Error('all inputs must have the same length');
      const q = new Int32Array(S); for (let r = 0; r < p.length; r++) q[o[r]] = p[r]; out[i] = { length: len, packedPlain: q }; }); return out; }
  *#unpack(args) { const { plan } = this, c = this.ctx, b = args[0], { cols, W } = packLayout(plan);
    if (!this.packW || W !== this.packW) throw new Error('keys were not made for packed runs of this plan');
    if (!Number.isSafeInteger(b.length) || b.length < 1 || b.length > W || !Array.isArray(b.blocks) || b.blocks.length !== 1) throw new Error('bad packed bundle');
    const out = this.#packPlain(args, b.length);
    const [x] = yield [['lDeserialize', c, b.blocks[0]]]; if (n.lInfo(x).level !== this.top) throw new Error('inputs must be fresh encryptions for this plan');
    const parts = (yield* this.#rotParts(x)).map((y) => this.#down(y));
    cols.forEach(({ input, part }, j) => { const d = plan.onehot[input];
      if (d) { out[input] ??= { length: b.length, onehot: { lo: d[0], k: d[1] - d[0] + 1 }, pre: [] }; out[input].pre[part] = [parts[j]]; } else out[input] = { length: b.length, pre: [parts[j]] }; });
    return out; }
  // masked packed run: rotate the stored mask's parts apart, then shift (one-hot) or offset (plain) them by the blinded values
  // a packed mask's parts, per input, rotated into place (one-hot inputs: all k indicators, the last rebuilt as 1 - sum;
  // every part has factor 1, so its coefficients are -1). Precomputed by storeMaskAsync when it can.
  *#maskParts(m) { if (m.pre) return m.pre; const { cols } = packLayout(this.plan), c = this.ctx, parts = yield* this.#rotParts(m.x), pre = new Map();
    for (const i of new Set(cols.map((q) => q.input))) { const d = this.plan.onehot[i], ps = cols.map((q, j) => (q.input === i ? parts[j] : null)).filter(Boolean);
      pre.set(i, d && ps.length === d[1] - d[0] ? [...ps, n.lLinComb(c, ps, new Int32Array(ps.length).fill(-1), 1, false)] : ps); }
    // a one-row run has one shift value per input: the shift is a relabeling, so the parts can go down to the plan's
    // level now (the run then does no arithmetic before the plan itself)
    if (m.length === 1) { const all = [...pre.values()].flat(), L0 = this.plan.levels, sw = yield all.map((x) => ['lModSwitchKeep', c, x, L0, false]); let z = 0;
      for (const [i, ps] of pre) pre.set(i, ps.map(() => sw[z++])); m.atPlan = true; }
    return pre; }
  /** storeMask, and for a packed mask the server's offline work too (rotating its parts apart, on the pool), so the run
   *  that uses it only shifts. At most maxPrepared (default 4) masks are held prepared: each takes ~50 ciphertexts. */
  async storeMaskAsync(off) { this.storeMask(off); const m = this.masks.get(off.id); if (!m.packed) return;
    const held = [...this.masks.values()].filter((x) => x.pre || x.ready).length; if (held > (this.maxPrepared ?? 4)) return;
    m.ready = (async () => { const g = this.#maskParts(m); let r = g.next(); while (!r.done) r = g.next(await Promise.all(r.value.map(([f, ...xs]) => (n[f + 'Async'] ?? n[f])(...xs)))); m.pre = r.value; })();
    try { await m.ready; } finally { m.ready = null; } }
  *#unpackMasked(args) { const { plan } = this, c = this.ctx, e = args[0], { cols, W } = packLayout(plan);
    if (!this.packW || W !== this.packW || !this.masked) throw new Error('keys were not made for masked packed runs of this plan');
    if (!Number.isSafeInteger(e.length) || e.length < 1 || e.length > W || !e.s) throw new Error('bad masked packed input');
    const out = this.#packPlain(args, e.length), m = this.#takeMask(e, 1, null), pre = yield* this.#maskParts(m), o = orbit(c);
    const inputs = [...pre.keys()]; if (Object.keys(e.s).length !== inputs.length) throw new Error('masked packed input: wrong inputs');
    const scatter = (v) => { if (!(v instanceof Int32Array) || v.length !== e.length) throw new Error('masked packed input: bad values'); const q = new Int32Array(S); for (let r = 0; r < v.length; r++) q[o[r]] = v[r]; return q; };
    const shifts = []; // [input, k, parts, s] for one batch on the pool
    for (const i of inputs) { const d = plan.onehot[i], full = pre.get(i), sv = scatter(e.s[i]);
      if (d) { const k = d[1] - d[0] + 1; if (e.s[i].some((v) => v < 0 || v >= k)) throw new Error('masked value out of range');
        if (m.atPlan) { const v = e.s[i][0]; out[i] = { length: 1, onehot: { lo: d[0], k }, pre: full.map((_, j) => [full[(j - v + k) % k]]) }; } // [x = j] = [r = j - s]
        else shifts.push([i, k, d, full, sv]); }
      else out[i] = { length: e.length, pre: [this.#down(n.lAddPlain(c, full[0], sv))] }; }
    const sh = shifts.length ? yield shifts.map(([, , , full, sv]) => ['lShiftOneHot', c, full, sv]) : [];
    shifts.forEach(([i, k, d], z) => { out[i] = { length: e.length, onehot: { lo: d[0], k }, pre: sh[z].map((x) => [this.#down(x)]) }; });
    return out; }
  #prep(args) {
    const { plan } = this; if (args.length !== plan.arity) throw new Error(`expected ${plan.arity} inputs`);
    let len = null;
    for (let i = 0; i < args.length; i++) { const l = args[i] && args[i].length;
      if (!Number.isSafeInteger(l) || l < 1) throw new Error('bad input length'); if (len !== null && l !== len) throw new Error('all inputs must have the same length'); len = l; }
    return { len, nb: Math.ceil(len / S) }; }
  *#node(s, a, args, len, nb, st) {
    const { plan } = this, c = this.ctx, self = this;
    const blk = (v, i) => (v.bcast ? v.blocks[0] : v.blocks[i]);
    const each = (k, f) => Array.from({ length: k }, (_, i) => f(i));
    const fresh = (x) => { const l = n.lInfo(x).level; if (l >= plan.levels && l <= this.top) return this.#down(x);
      throw new Error('inputs must be fresh encryptions for this plan'); };
    switch (s.op) {
      case 'ohinput': { const e = args[s.index], d = plan.onehot[s.index];
        if (e && e.masked) { const m = this.#takeMask(e, nb, d); return { oh: yield* self.#unmaskOh(m, e, nb), bcast: false }; }
        if (e && e.pre) { const oh = e.pre.map((p) => p.slice()); if (oh.length === e.onehot.k - 1) { const ks = new Int32Array(oh.length).fill(-1);
            oh.push(yield each(nb, (i) => ['lLinComb', c, oh.map((p) => p[i]), ks, 1, false])); } return { oh, bcast: false }; }
        if (!e || !e.onehot || e.onehot.lo !== d[0] || e.onehot.k !== d[1] - d[0] + 1 || !(e.parts.length === e.onehot.k || (e.onehot.k >= 2 && e.parts.length === e.onehot.k - 1))) throw new Error(`input ${s.index} must be one-hot over [${d[0]}, ${d[1]}]`);
        for (const p of e.parts) if (!Array.isArray(p.blocks) || p.blocks.length !== nb) throw new Error('input block count mismatch');
        const flat = (yield e.parts.flatMap((p) => p.blocks.map((b) => ['lDeserialize', c, b]))).map(fresh);
        const oh = e.parts.map((_, t) => flat.slice(t * nb, (t + 1) * nb));
        if (oh.length === e.onehot.k - 1) { const ks = new Int32Array(oh.length).fill(-1); // compact upload: [x = hi] = 1 - sum of the others
          oh.push(yield each(nb, (i) => ['lLinComb', c, oh.map((p) => p[i]), ks, 1, false])); }
        return { oh, bcast: false }; }
      case 'input': { const e = args[s.index];
        if (e && e.masked) { const m = this.#takeMask(e, nb, null); // x = r + s: a plaintext add, no level used
          return { blocks: m.blocks.map((x, i) => { const q = new Int32Array(S); q.set(e.s.subarray(i * S, Math.min((i + 1) * S, e.length))); return this.#down(n.lAddPlain(c, x, q)); }), bcast: false }; }
        if (e && e.pre) return { blocks: e.pre, bcast: false };
        if (!e || !Array.isArray(e.blocks) || e.blocks.length !== nb) throw new Error('input block count mismatch');
        const blocks = (yield e.blocks.map((b) => ['lDeserialize', c, b])).map(fresh); return { blocks, bcast: false }; }
      case 'plain': { if (args[s.index].packedPlain) { const q = args[s.index].packedPlain; return { raw: [q], plain: [n.lEncodePlain(c, q)], bcast: false }; }
        const p = Int32Array.from(args[s.index]); const raw = each(nb, (i) => { const q = new Int32Array(S); q.set(p.subarray(i * S, Math.min((i + 1) * S, len))); return q; });
        return { raw, plain: raw.map((q) => n.lEncodePlain(c, q)), bcast: false }; }
      case 'lcomb': { const bc = a.every((x) => x.bcast); const blk = (v, i) => (v.bcast ? v.blocks[0] : v.blocks[i]);
        return { blocks: yield each(bc ? 1 : nb, (i) => ['lLinComb', c, a.map((x) => blk(x, i)), s.extra.ks, s.extra.c0, true]), bcast: bc }; }
      case 'dote': { const k = s.args.length / 2; const bc = a.every((x) => x.bcast);
        return { blocks: yield each(bc ? 1 : nb, (i) => ['lDot', c, a.slice(0, k).map((x) => blk(x, i)), a.slice(k).map((x) => blk(x, i)), this.evk]), bcast: bc }; }
      case 'dotp': { const k = s.args.length / 2; for (let t = 0; t < k; t++) if (a[t].bcast) throw new Error('dot of a total with a plaintext array: not supported');
        return { blocks: yield each(nb, (i) => ['lDotPlain', c, a.slice(0, k).map((e) => e.blocks[i]), a.slice(k).map((p) => p.plain[i])]), bcast: false }; }
      case 'ohmap': return { blocks: yield each(nb, (i) => ['lLinComb', c, a[0].oh.map((p) => p[i]), s.extra.vals, 0, true]), bcast: false };
      case 'ohmapoh': { const { vals, lo, hi, sw } = s.extra; const k = hi - lo + 1; // sw: see the depth model
        const flat = yield each(k * nb, (z) => { const t = Math.floor(z / nb), i = z % nb; return ['lLinComb', c, a[0].oh.map((p) => p[i]), Int32Array.from(vals, (u) => (u === lo + t ? 1 : 0)), 0, sw]; });
        return { oh: each(k, (t) => flat.slice(t * nb, (t + 1) * nb)), bcast: false }; }
      case 'ohgen': { const { ka, kb, vals, lo, hi, rowSwitch } = s.extra; const k = hi - lo + 1;
        const flat = yield* self.#all(each(k * nb, (z) => { const t = Math.floor(z / nb), i = z % nb; return self.#dotTable(a[0].oh, a[1].oh, i, ka, kb, Int32Array.from(vals, (u) => (u === lo + t ? 1 : 0)), rowSwitch); }));
        return { oh: each(k, (t) => flat.slice(t * nb, (t + 1) * nb)), bcast: false }; }
      case 'oh2': { const { ka, kb, vals, rowSwitch } = s.extra; return { blocks: yield* self.#all(each(nb, (i) => self.#dotTable(a[0].oh, a[1].oh, i, ka, kb, vals, rowSwitch))), bcast: false }; }
      case 'add': case 'sub': { const fn = s.op === 'add' ? 'lAdd' : 'lSub';
        if (a[0].plain || a[1].plain) { const e = a[0].plain ? a[1] : a[0], p = a[0].plain ? a[0] : a[1];
          const neg = (q) => Int32Array.from(q, (v) => -v);
          if (s.op === 'add') return { blocks: each(nb, (i) => n.lAddPlain(c, e.blocks[i], p.raw[i])), bcast: false };
          if (a[1].plain) return { blocks: each(nb, (i) => n.lAddPlain(c, e.blocks[i], neg(p.raw[i]))), bcast: false }; // enc - plain
          return { blocks: each(nb, (i) => n.lAddPlain(c, n.lMulScalar(c, e.blocks[i], -1), p.raw[i])), bcast: false }; } // plain - enc
        const b = a[0].bcast && a[1].bcast; return { blocks: yield each(b ? 1 : nb, (i) => [fn, c, blk(a[0], i), blk(a[1], i)]), bcast: b }; }
      case 'mul': {
        if (a[0].plain || a[1].plain) { const [e, p] = a[0].plain ? [a[1], a[0]] : [a[0], a[1]]; return { blocks: each(nb, (i) => n.lMulPlain(c, blk(e, i), p.plain[i])), bcast: false }; }
        const b = a[0].bcast && a[1].bcast; return { blocks: yield each(b ? 1 : nb, (i) => (s.raw ? ['lMulRaw', c, blk(a[0], i), blk(a[1], i)] : ['lMul', c, blk(a[0], i), blk(a[1], i), this.evk])), bcast: b }; }
      case 'scale': return { blocks: yield a[0].blocks.map((x) => ['lScale', c, x, s.extra, Math.abs(s.extra) > 1]), bcast: a[0].bcast };
      case 'addc': return { blocks: a[0].blocks.map((x) => n.lAddPlain(c, x, this.#const(s.extra))), bcast: a[0].bcast };
      case 'lut': return { blocks: yield a[0].blocks.map((x) => ['lLut', c, x, s.extra.lo, s.extra.vals, this.evk]), bcast: a[0].bcast };
      case 'sum': {
        let blocks = a[0].blocks;
        if (plan.info.get(s).mask && len % S !== 0) { // zero the padding slots of the last block (one level, like the plan assumed)
          if (!st.mask) { const m = new Int32Array(S); m.fill(1, 0, len - (nb - 1) * S); st.mask = n.lEncodePlain(c, m); }
          const one = n.lEncodePlain(c, this.#const(1));
          blocks = blocks.map((b, i) => n.lMulPlain(c, b, i === nb - 1 ? st.mask : one));
        }
        const ts = yield blocks.map((b) => ['lSumSlots', c, b, this.gk]);
        let tot = ts[0]; for (let i = 1; i < ts.length; i++) tot = n.lAdd(c, tot, ts[i]);
        return { blocks: [n.lModSwitch(c, tot)], bcast: true }; }
    }
    throw new Error(`unknown op ${s.op}`);
  }
  #output(o, len, nb, packed) { const blocks = o.bcast ? Array.from({ length: nb }, () => o.blocks[0]) : o.blocks; const r = { length: len, blocks: blocks.map((b) => n.lSerialize(b)) }; if (packed) r.packed = true; return r; }
  /** Evaluate the plan synchronously. */
  run(...args) {
    let packed = false; if (args[0] && (args[0].packedBundle || args[0].packedMasked)) { const g = args[0].packedMasked ? this.#unpackMasked(args) : this.#unpack(args); let r = g.next(); while (!r.done) r = g.next(r.value.map(([f, ...xs]) => n[f](...xs))); args = r.value; packed = true; }
    const { len, nb } = this.#prep(args), val = new Map(), st = { packed };
    for (const s of this.plan.order) { const g = this.#node(s, s.args.map((x) => val.get(x)), args, len, nb, st);
      let r = g.next(); while (!r.done) r = g.next(r.value.map(([f, ...xs]) => n[f](...xs))); val.set(s, r.value); }
    const res = this.plan.outs.map((o) => this.#output(val.get(o), len, nb, st.packed)); return this.plan.multi ? res : res[0];
  }
  /** Evaluate the plan with independent operations running concurrently on the libuv pool (UV_THREADPOOL_SIZE). */
  async runAsync(...args) {
    if (args[0] && args[0].packedMasked) { const m = this.masks.get(args[0].id); if (m && m.ready) await m.ready.catch(() => {}); } // a mask still being prepared
    let packed = false; if (args[0] && (args[0].packedBundle || args[0].packedMasked)) { const g = args[0].packedMasked ? this.#unpackMasked(args) : this.#unpack(args); let r = g.next(); while (!r.done) r = g.next(await Promise.all(r.value.map(([f, ...xs]) => (n[f + 'Async'] ?? n[f])(...xs)))); args = r.value; packed = true; }
    const { len, nb } = this.#prep(args), val = new Map(), st = { packed };
    for (const s of this.plan.order) val.set(s, (async () => {
      const g = this.#node(s, await Promise.all(s.args.map((x) => val.get(x))), args, len, nb, st);
      let r = g.next(); while (!r.done) r = g.next(await Promise.all(r.value.map(([f, ...xs]) => n[f + 'Async'](...xs)))); return r.value; })());
    // settle every node (no unhandled rejections), then report the first failure
    const all = await Promise.allSettled([...val.values()]); const bad = all.find((x) => x.status === 'rejected'); if (bad) throw bad.reason;
    const res = await Promise.all(this.plan.outs.map(async (o) => this.#output(await val.get(o), len, nb, st.packed))); return this.plan.multi ? res : res[0];
  }
}

module.exports = { encodeMask, decodeMask, withT, validT, LSym, compileLeveled, fromJSON, select, table, ohDomain, encodeInput, checkInput, LClient, LServer, polyDepth, lutDepth, encodeKeys, decodeKeys, encodeRun, decodeRun, encodeOut, decodeOut };
