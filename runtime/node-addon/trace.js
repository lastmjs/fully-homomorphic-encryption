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
  #chk(o) { if (!(o instanceof Sym)) throw new TypeError('expected an encrypted value'); if (this.reduced || o.reduced) throw new Error('cannot combine a reduced scalar further (results go to the key holder)'); return o; }
  add(o) { this.#chk(o); return new Sym('add', [this, o], Math.max(this.degree, o.degree)); }
  mul(o) { this.#chk(o); return new Sym('mul', [this, o], this.degree + o.degree); }
  scale(k) { this.#chk(this); return new Sym('scale', [this], this.degree, k); }
  shift(k) { this.#chk(this); return new Sym('shift', [this], this.degree, k); }
  affine(a, b) { this.#chk(this); return new Sym('affine', [this], this.degree, [a, b]); }
  sum() { this.#chk(this); return new Sym('sum', [this], this.degree); }
  dot(o) { this.#chk(o); return new Sym('dot', [this, o], this.degree + o.degree); }
}
// With { refresh: true }, products that would exceed maxDegree are allowed: the planner inserts refresh points
// (the key holder decrypts and re-encrypts the operand, resetting it to degree 1), and run() becomes async,
// taking refresh(encryptedArray) -> Promise<EncryptedArray> (e.g. an HTTP round trip to the client).
function compile(fn, { maxDegree = 2, refresh = false } = {}) {
  const inputs = Array.from({ length: fn.length }, (_, i) => Object.assign(new Sym('input', [], 1), { index: i }));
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
      let e;
      if (s.op === 'input') e = 1;
      else if (s.op === 'mul' || s.op === 'dot') {
        let [a, b] = s.args;
        while (d(a) + d(b) > maxDegree) { const hi = d(a) >= d(b) ? a : b; if (d(hi) === 1) throw new Error('maxDegree must be at least 2'); refreshed.add(hi); }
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
        const a = s.args.map((x) => val.get(x));
        let v;
        switch (s.op) {
          case 'input': v = enc[s.index]; break;
          case 'add': v = native.add(a[0], a[1]); break;
          case 'mul': v = (deg1(s.args[0]) && deg1(s.args[1])) ? native.mul(a[0], a[1]) : native.mulAny(a[0], a[1]); break;
          case 'scale': v = native.scale(a[0], s.extra); break;
          case 'shift': v = native.shift(a[0], s.extra); break;
          case 'affine': v = native.affine(a[0], s.extra[0], s.extra[1]); break;
          case 'sum': v = native.sum(a[0]); break;
          case 'dot': v = (deg1(s.args[0]) && deg1(s.args[1])) ? native.dot(a[0], a[1]) : native.sum(native.mulAny(a[0], a[1])); break;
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
module.exports = { compile };
