// Tiny tracing compiler: write a function over symbolic encrypted vectors with method chaining
// (JS has no operator overloading), get a checked plan that runs on the keyless Server.
//
//   const prog = compile((x, y) => x.mul(y).add(x.scale(3)).shift(1).sum(), { maxDegree: 2 });
//   prog.degree           // 2
//   prog.run(server, X, Y) // EncryptedScalar / EncryptedArray
//
// Degree tracking: inputs degree 1; add -> max; mul -> sum; scale/shift/affine/plain ops keep degree.
// The plan is rejected if any value exceeds maxDegree (the build's exact-decryption capacity, e.g.
// 2 at ell2 or default with tbig, 3 at ell3, 5 at ell4, 6 at ell5).
const SYNC = Symbol('sync');
class Sym {
  constructor(op, args, degree, extra) { this.op = op; this.args = args; this.degree = degree; this.extra = extra; this.reduced = op === 'sum' || op === 'dot'; }
  #chk(o) { if (!(o instanceof Sym)) throw new TypeError('expected an encrypted value'); if (this.reduced || o.reduced) throw new Error('cannot combine a reduced scalar further (results go to the key holder)');
    if (this.degree === 0 && o.degree === 0) throw new Error('both operands are plaintext: compute that in ordinary JS'); return o; }
  add(o) { this.#chk(o); return new Sym('add', [this, o], Math.max(this.degree, o.degree)); }
  mul(o) { this.#chk(o); return new Sym('mul', [this, o], this.degree + o.degree); }
  scale(k) { this.#encOnly(); this.#chk(this); return new Sym('scale', [this], this.degree, k); }
  shift(k) { this.#encOnly(); this.#chk(this); return new Sym('shift', [this], this.degree, k); }
  affine(a, b) { this.#encOnly(); this.#chk(this); return new Sym('affine', [this], this.degree, [a, b]); }
  #encOnly() { if (this.degree === 0) throw new Error('plaintext input: compute that in ordinary JS'); }
  sum() { this.#encOnly(); this.#chk(this); return new Sym('sum', [this], this.degree); }
  dot(o) { this.#chk(o); return new Sym('dot', [this, o], this.degree + o.degree); }
}
// With { refresh: true }, products that would exceed maxDegree are allowed: the planner inserts refresh points
// (the key holder decrypts and re-encrypts the operand, resetting it to degree 1), and run() becomes async,
// taking refresh(encryptedArray) -> Promise<EncryptedArray> (e.g. an HTTP round trip to the client).
// plainInputs: indices of inputs that are plaintext (server-known arrays, degree 0): add/mul/dot with them
// lower to addPlain/mulPlain (no degree growth). Pass them to run() as arrays or Server.encodePlain() results.
function compile(fn, { maxDegree = 2, refresh = false, arity, plainInputs = [] } = {}) {
  const plainSet = new Set(plainInputs);
  const inputs = Array.from({ length: arity ?? fn.length }, (_, i) => Object.assign(new Sym('input', [], plainSet.has(i) ? 0 : 1), { index: i }));
  const out = fn(...inputs);
  if (!(out instanceof Sym)) throw new TypeError('function must return an encrypted value');
  // topological order + checks
  const order = [], seen = new Set(); let degree = 0;
  (function visit(s) { if (seen.has(s)) return; seen.add(s); s.args.forEach(visit); order.push(s); degree = Math.max(degree, s.degree); })(out);
  const refreshed = new Set(); // nodes whose value is refreshed (reset to degree 1) before use
  if (refresh) {
    // recompute effective degrees, refreshing the higher-degree operand(s) of any product that would overflow
    const eff = new Map(); degree = 0;
    for (const s of order) {
      const d = (a) => (refreshed.has(a) ? 1 : eff.get(a));
      if (s.op === 'input' && s.degree === 0) { eff.set(s, 0); continue; }
      let e;
      if (s.op === 'input') e = s.degree;
      else if (s.op === 'mul' || s.op === 'dot') {
        let [a, b] = s.args;
        while (d(a) + d(b) > maxDegree) { const hi = d(a) >= d(b) ? a : b; if (hi.degree === 0) throw new Error('internal: refresh of plaintext'); if (d(hi) === 1) throw new Error('maxDegree must be at least 2'); refreshed.add(hi); }
        e = d(a) + d(b);
      } else if (s.op === 'add') e = Math.max(d(s.args[0]), d(s.args[1]));
      else e = d(s.args[0]);
      if (e > maxDegree) throw new Error('internal: degree overflow');
      eff.set(s, e); degree = Math.max(degree, e);
    }
    for (const s of order) s.eff = refreshed.has(s) ? 1 : eff.get(s);
  } else {
    for (const s of order) s.eff = s.degree;
  }
  if (degree > maxDegree) throw new Error(`program reaches degree ${degree} > maxDegree ${maxDegree}: needs more limbs, or compile with { refresh: true }`);
  // dot of two degree-1 inputs uses the fused kernel; higher degrees fall back to mul + sum
  return {
    degree, nodes: order.length, refreshes: refreshed.size,
    /** Portable plan: data only (op names, operand indices, integer constants), safe to send to a server. */
    toJSON() {
      const idx = new Map(order.map((s, i) => [s, i]));
      return { v: 1, inputs: inputs.length, plainInputs: [...plainSet], nodes: order.map((s) => ({ op: s.op, args: s.args.map((a) => idx.get(a)), ...(s.op === 'input' ? { index: s.index } : {}), ...(s.extra !== undefined ? { k: s.extra } : {}) })) };
    },
    run(server, ...enc) {
      if (refreshed.size) throw new Error('this plan needs refresh: use runAsync(server, refreshFn, ...inputs)');
      return this.runAsync(server, null, ...enc, SYNC);
    },
    runAsync(server, refreshFn, ...enc) {
      const sync = enc[enc.length - 1] === SYNC; if (sync) enc.pop();
      if (enc.length !== inputs.length) throw new Error(`expected ${inputs.length} inputs`);
      const val = new Map(); const native = server;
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
        if (refreshed.has(s)) return Promise.resolve(refreshFn(v)).then((r) => { val.set(s, r); return step(i + 1); });
        val.set(s, v);
      }
      return sync ? val.get(out) : Promise.resolve(val.get(out));
      };
      const deg1 = (x) => (refreshed.has(x) ? 1 : x.eff) === 1;
      return step(0);
    },
  };
}
// Rebuild a program from a plan (e.g. received over HTTP). Validates everything: known ops only, operands
// strictly earlier, integer constants, bounded size. The result is re-planned (degree check / refresh points)
// by compile() with the server's own maxDegree, so a client can't push a value past the decryptable degree.
const OPS = { add: 2, mul: 2, dot: 2, scale: 1, shift: 1, affine: 1, sum: 1 };
function fromJSON(plan, opts = {}) {
  if (!plan || plan.v !== 1 || !Number.isInteger(plan.inputs) || plan.inputs < 1 || plan.inputs > 64 || !Array.isArray(plan.nodes) || plan.nodes.length < 1 || plan.nodes.length > 10000) throw new Error('bad plan');
  const isInt = (k) => Number.isSafeInteger(k);
  plan.nodes.forEach((n, i) => {
    if (n.op === 'input') { if (!Number.isInteger(n.index) || n.index < 0 || n.index >= plan.inputs || (n.args && n.args.length)) throw new Error(`bad input node ${i}`); return; }
    if (!(n.op in OPS) || !Array.isArray(n.args) || n.args.length !== OPS[n.op] || !n.args.every((a) => Number.isInteger(a) && a >= 0 && a < i)) throw new Error(`bad node ${i}`);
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
  return compile(fn, { ...opts, arity: plan.inputs, plainInputs });
}
module.exports = { compile, fromJSON };
