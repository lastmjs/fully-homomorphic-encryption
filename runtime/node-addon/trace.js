// Tiny tracing compiler: write a function over symbolic encrypted vectors with method chaining
// (JS has no operator overloading), get a checked plan that runs on the keyless Server.
//
//   const prog = compile((x, y) => x.mul(y).add(x.scale(3)).shift(1).sum());
//   prog.run(server, X, Y)   // EncryptedScalar / EncryptedArray
//
// Planning tracks, for every value, its ciphertext degree AND a log2 bound on its noise, and rejects (or,
// with { refresh: true }, inserts refresh points before) any value that would not decrypt exactly.
// Noise model (bits), calibrated to measured capacities (default t = 65537: degree 3 at 3 limbs,
// 5 at 4, 6 at 5; t ~ 2^30: one product needs 3 limbs):
//   fresh encryption        F = log2(t) + 8
//   enc x enc               bits(a) + bits(b)
//   enc x plaintext vector  bits(a) + log2(t) + 7          (worst-case plaintext polynomial)
//   scale / affine by k     bits(a) + log2(|k mod t| centered)
//   add                     max + 1;  shift / plaintext add: + 1
//   sum / dot reduction     + log2(maxBlocks)
// Budget: log2(Q) - 4 = 31 * limbs - 4. Degree is also capped (decryption handles at most 12).
const SYNC = Symbol('sync');
class Sym {
  constructor(op, args, degree, extra) { this.op = op; this.args = args; this.degree = degree; this.extra = extra; this.reduced = op === 'sum' || op === 'dot'; }
  #chk(o) { if (!(o instanceof Sym)) throw new TypeError('expected an encrypted value'); if (this.reduced || o.reduced) throw new Error('cannot combine a reduced scalar further (results go to the key holder)');
    if (this.degree === 0 && o.degree === 0) throw new Error('both operands are plaintext: compute that in ordinary JS'); return o; }
  #encOnly() { if (this.degree === 0) throw new Error('plaintext input: compute that in ordinary JS'); }
  #int(k) { if (!Number.isSafeInteger(k)) throw new TypeError('constants must be safe integers'); return k; }
  add(o) { this.#chk(o); return new Sym('add', [this, o], Math.max(this.degree, o.degree)); }
  mul(o) { this.#chk(o); return new Sym('mul', [this, o], this.degree + o.degree); }
  scale(k) { this.#encOnly(); this.#chk(this); return new Sym('scale', [this], this.degree, this.#int(k)); }
  shift(k) { this.#encOnly(); this.#chk(this); return new Sym('shift', [this], this.degree, this.#int(k)); }
  affine(a, b) { this.#encOnly(); this.#chk(this); return new Sym('affine', [this], this.degree, [this.#int(a), this.#int(b)]); }
  sum() { this.#encOnly(); this.#chk(this); return new Sym('sum', [this], this.degree); }
  dot(o) { this.#chk(o); return new Sym('dot', [this, o], this.degree + o.degree); }
}
let defaultParams = null;
function buildParams() { if (!defaultParams) { const p = require('./fhe31.node').params(); defaultParams = { t: p.t, ell: p.ell }; } return defaultParams; }

// Options:
//   refresh      insert refresh points (key holder decrypts + re-encrypts) instead of rejecting
//   plainInputs  indices of plaintext (server-known) inputs; add/mul/dot with them lower to addPlain/mulPlain
//   params       { t, ell } of the build that will run the plan (default: this addon's build)
//   maxDegree    optional extra cap on ciphertext degree (default 12, the decryptable maximum)
//   maxBlocks    largest input size in 16384-slot blocks the plan must be safe for (default 1024 = 2^24 slots)
function compile(fn, { maxDegree = 12, refresh = false, arity, plainInputs = [], params, maxBlocks = 1024 } = {}) {
  const { t, ell } = params ?? buildParams();
  if (!Number.isInteger(maxDegree) || maxDegree < 1 || maxDegree > 12) throw new Error('maxDegree must be an integer in [1, 12]');
  const logT = Math.log2(t), F = logT + 8, PLAIN = logT + 7, BUDGET = 31 * ell - 4, SUMB = Math.log2(Math.max(1, maxBlocks));
  const kbits = (k) => { let c = ((k % t) + t) % t; if (c > t / 2) c = t - c; return Math.log2(Math.max(1, c)); };
  const plainSet = new Set(plainInputs);
  const inputs = Array.from({ length: arity ?? fn.length }, (_, i) => Object.assign(new Sym('input', [], plainSet.has(i) ? 0 : 1), { index: i }));
  const out = fn(...inputs);
  if (!(out instanceof Sym)) throw new TypeError('function must return an encrypted value');
  if (out.degree === 0) throw new Error('result is plaintext');
  // topological order (iterative DFS; no recursion limit)
  const order = [], state = new Map(), stack = [[out, 0]];
  while (stack.length) {
    const top = stack[stack.length - 1], [s, i] = top;
    if (i === 0) { if (state.get(s) === 2) { stack.pop(); continue; } state.set(s, 1); }
    if (i < s.args.length) { top[1]++; const c = s.args[i]; if (!state.has(c)) stack.push([c, 0]); }
    else { stack.pop(); if (state.get(s) !== 2) { state.set(s, 2); order.push(s); } }
  }
  // planning: effective (degree, noise bits) per node; refreshed values count as fresh
  const refreshed = new Set(), eff = new Map();
  const get = (a) => (refreshed.has(a) ? { d: 1, b: F } : eff.get(a));
  const evalNode = (s) => {
    const [A, B] = s.args.map(get);
    switch (s.op) {
      case 'input': return s.degree === 0 ? { d: 0, b: 0 } : { d: 1, b: F };
      case 'add': return B.d === 0 ? { d: A.d, b: A.b + 1 } : A.d === 0 ? { d: B.d, b: B.b + 1 } : { d: Math.max(A.d, B.d), b: Math.max(A.b, B.b) + 1 };
      case 'mul': case 'dot': {
        const r = B.d === 0 ? { d: A.d, b: A.b + PLAIN } : A.d === 0 ? { d: B.d, b: B.b + PLAIN } : { d: A.d + B.d, b: A.b + B.b };
        if (s.op === 'dot') r.b += SUMB; return r; }
      case 'scale': return { d: A.d, b: A.b + kbits(s.extra) };
      case 'shift': return { d: A.d, b: A.b + 1 };
      case 'affine': return { d: A.d, b: A.b + kbits(s.extra[0]) + 1 };
      case 'sum': return { d: A.d, b: A.b + SUMB };
    }
  };
  const fits = (r) => r.d <= maxDegree && r.b <= BUDGET;
  let degree = 0, maxBits = 0;
  for (const s of order) {
    let r = evalNode(s);
    while (!fits(r)) {
      // refresh the noisiest encrypted operand that isn't already fresh
      const cands = s.args.filter((a) => a.degree > 0 && !refreshed.has(a) && (get(a).d > 1 || get(a).b > F));
      if (!refresh || !cands.length) {
        throw new Error(`value would not decrypt exactly (degree ${r.d}, noise ~2^${r.b.toFixed(0)} vs budget 2^${BUDGET} at ${ell} limbs, t = ${t})` +
          (refresh ? ': even fresh operands are too noisy for this op (large scalar or plaintext?)' : ': use more limbs, smaller constants, or compile with { refresh: true }'));
      }
      cands.sort((x, y) => get(y).b - get(x).b); refreshed.add(cands[0]); r = evalNode(s);
    }
    eff.set(s, r); degree = Math.max(degree, r.d); maxBits = Math.max(maxBits, r.b);
  }
  // last use of each node (to free intermediates early)
  const idx = new Map(order.map((s, i) => [s, i])), lastUse = new Map();
  order.forEach((s, i) => s.args.forEach((a) => lastUse.set(a, i)));
  return {
    degree, nodes: order.length, refreshes: refreshed.size, noiseBits: Math.ceil(maxBits), budgetBits: BUDGET,
    /** Portable plan: data only (op names, operand indices, integer constants), safe to send to a server. */
    toJSON() {
      return { v: 1, inputs: inputs.length, plainInputs: [...plainSet], nodes: order.map((s) => ({ op: s.op, args: s.args.map((a) => idx.get(a)), ...(s.op === 'input' ? { index: s.index } : {}), ...(s.extra !== undefined ? { k: s.extra } : {}) })) };
    },
    /** Indices (into toJSON().nodes) of the values the server will send for refresh, in order. */
    refreshOrder() { return order.map((s, i) => (refreshed.has(s) ? i : -1)).filter((i) => i >= 0); },
    run(server, ...enc) {
      if (refreshed.size) throw new Error('this plan needs refresh: use runAsync(server, refreshFn, ...inputs)');
      return this.runAsync(server, null, ...enc, SYNC);
    },
    runAsync(server, refreshFn, ...enc) {
      const sync = enc[enc.length - 1] === SYNC; if (sync) enc.pop();
      if (enc.length !== inputs.length) throw new Error(`expected ${inputs.length} inputs`);
      const val = new Map(); const native = server;
      const deg1 = (x) => get(x).d === 1;
      const step = (i) => {
        for (; i < order.length; i++) {
          const s = order[i];
          const a = s.args.map((x) => val.get(x)); const isP = (j) => s.args[j].degree === 0;
          let v;
          switch (s.op) {
            case 'input': v = enc[s.index]; break;
            case 'add': v = isP(1) ? native.addPlain(a[0], a[1]) : isP(0) ? native.addPlain(a[1], a[0]) : native.add(a[0], a[1]); break;
            case 'mul': v = isP(1) ? native.mulPlain(a[0], a[1]) : isP(0) ? native.mulPlain(a[1], a[0]) : (deg1(s.args[0]) && deg1(s.args[1])) ? native.mul(a[0], a[1]) : native.mulAny(a[0], a[1]); break;
            case 'scale': v = native.scale(a[0], s.extra); break;
            case 'shift': v = native.shift(a[0], s.extra); break;
            case 'affine': v = native.affine(a[0], s.extra[0], s.extra[1]); break;
            case 'sum': v = native.sum(a[0]); break;
            case 'dot': v = isP(1) ? native.sum(native.mulPlain(a[0], a[1])) : isP(0) ? native.sum(native.mulPlain(a[1], a[0])) : (deg1(s.args[0]) && deg1(s.args[1])) ? native.dot(a[0], a[1]) : native.sum(native.mulAny(a[0], a[1])); break;
          }
          for (const x of s.args) if (lastUse.get(x) === i && x !== out) val.delete(x); // free intermediates early
          if (refreshed.has(s)) return Promise.resolve(refreshFn(v)).then((r) => { val.set(s, r); return step(i + 1); });
          val.set(s, v);
        }
        return sync ? val.get(out) : Promise.resolve(val.get(out));
      };
      return step(0);
    },
  };
}
// Rebuild a program from a plan (e.g. received over HTTP). Validates everything: known ops only, operands
// strictly earlier, integer constants, bounded size. The result is re-planned (noise/degree checks, refresh
// points) by compile() with the server's own parameters, so a client can't push a value past decryptability.
const OPS = { add: 2, mul: 2, dot: 2, scale: 1, shift: 1, affine: 1, sum: 1 };
function fromJSON(plan, opts = {}) {
  const maxNodes = opts.maxNodes ?? 10000;
  if (!plan || plan.v !== 1 || !Number.isInteger(plan.inputs) || plan.inputs < 1 || plan.inputs > 64 || !Array.isArray(plan.nodes) || plan.nodes.length < 1 || plan.nodes.length > maxNodes) throw new Error('bad plan');
  const isInt = (k) => Number.isSafeInteger(k);
  plan.nodes.forEach((n, i) => {
    if (!n || typeof n !== 'object') throw new Error(`bad node ${i}`);
    if (n.op === 'input') { if (!Number.isInteger(n.index) || n.index < 0 || n.index >= plan.inputs || (n.args && n.args.length)) throw new Error(`bad input node ${i}`); return; }
    if (typeof n.op !== 'string' || !Object.hasOwn(OPS, n.op) || !Array.isArray(n.args) || n.args.length !== OPS[n.op] || !n.args.every((a) => Number.isInteger(a) && a >= 0 && a < i)) throw new Error(`bad node ${i}`);
    if (n.op === 'scale' || n.op === 'shift') { if (!isInt(n.k)) throw new Error(`bad constant at ${i}`); }
    else if (n.op === 'affine') { if (!Array.isArray(n.k) || n.k.length !== 2 || !n.k.every(isInt)) throw new Error(`bad constants at ${i}`); }
  });
  const fn = (...ins) => {
    const v = [];
    for (const n of plan.nodes) {
      const a = (j) => v[n.args[j]];
      switch (n.op) {
        case 'input': v.push(ins[n.index]); break;
        case 'add': case 'mul': case 'dot': v.push(a(0)[n.op](a(1))); break;
        case 'scale': case 'shift': v.push(a(0)[n.op](n.k)); break;
        case 'affine': v.push(a(0).affine(n.k[0], n.k[1])); break;
        case 'sum': v.push(a(0).sum()); break;
      }
    }
    return v[v.length - 1];
  };
  const plainInputs = plan.plainInputs ?? [];
  if (!Array.isArray(plainInputs) || !plainInputs.every((i) => Number.isInteger(i) && i >= 0 && i < plan.inputs)) throw new Error('bad plainInputs');
  const { maxNodes: _, ...rest } = opts;
  return compile(fn, { ...rest, arity: plan.inputs, plainInputs });
}
module.exports = { compile, fromJSON };
