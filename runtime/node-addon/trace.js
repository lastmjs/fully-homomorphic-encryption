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
function compile(fn, { maxDegree = 2 } = {}) {
  const inputs = Array.from({ length: fn.length }, (_, i) => Object.assign(new Sym('input', [], 1), { index: i }));
  const out = fn(...inputs);
  if (!(out instanceof Sym)) throw new TypeError('function must return an encrypted value');
  // topological order + checks
  const order = [], seen = new Set(); let degree = 0;
  (function visit(s) { if (seen.has(s)) return; seen.add(s); s.args.forEach(visit); order.push(s); degree = Math.max(degree, s.degree); })(out);
  if (degree > maxDegree) throw new Error(`program reaches degree ${degree} > maxDegree ${maxDegree}: needs more limbs (or relinearization)`);
  // dot of two degree-1 inputs uses the fused kernel; higher degrees fall back to mul + sum
  return {
    degree, nodes: order.length,
    run(server, ...enc) {
      if (enc.length !== inputs.length) throw new Error(`expected ${inputs.length} inputs`);
      const val = new Map(); const native = server;
      for (const s of order) {
        const a = s.args.map((x) => val.get(x));
        let v;
        switch (s.op) {
          case 'input': v = enc[s.index]; break;
          case 'add': v = native.add(a[0], a[1]); break;
          case 'mul': v = (s.args[0].degree === 1 && s.args[1].degree === 1) ? native.mul(a[0], a[1]) : native.mulAny(a[0], a[1]); break;
          case 'scale': v = native.scale(a[0], s.extra); break;
          case 'shift': v = native.shift(a[0], s.extra); break;
          case 'affine': v = native.affine(a[0], s.extra[0], s.extra[1]); break;
          case 'sum': v = native.sum(a[0]); break;
          case 'dot': v = (s.args[0].degree === 1 && s.args[1].degree === 1) ? native.dot(a[0], a[1]) : native.sum(native.mulAny(a[0], a[1])); break;
        }
        val.set(s, v);
      }
      return val.get(out);
    },
  };
}
module.exports = { compile };
