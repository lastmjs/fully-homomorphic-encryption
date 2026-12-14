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
const n = require(path.join(__dirname, 'fhe31.node'));
const S = 16384, T = 65537, MAX_LEVELS = 13;

const lg = (v) => (v <= 1 ? 0 : Math.ceil(Math.log2(v)));
function psSplit(d) { let best = null;
  for (let k = 1; k <= Math.max(d, 1); k++) { const m = Math.ceil((d + 1) / k), cost = k - 1 + Math.max(m - 2, 0) + (m > 1 ? 1 : 0); if (!best || cost < best.cost) best = { k, m, cost }; }
  return best; }
function polyDepth(d) { if (d === 0) return 0; const { k, m } = psSplit(d), b = lg(k); return m === 1 ? b + 1 : Math.max(b + 1, b + lg(m - 1)) + 1; }
const lutDepth = (pts) => { let mx = 0; for (let d = 0; d < pts; d++) mx = Math.max(mx, polyDepth(d)); return mx; }; // the interpolant may have lower degree

class LSym {
  constructor(op, args, extra) { this.op = op; this.args = args; this.extra = extra; }
  #v(o) { if (o instanceof LSym) return o.#val(); if (Number.isSafeInteger(o)) return o; throw new TypeError('expected an encrypted value or a safe integer'); }
  get onehot() { return this.op === 'ohinput' || this.op === 'ohgen' || this.op === 'ohmapoh'; }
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

function compileLeveled(fn, { arity, plainInputs = [], onehot = {} } = {}) {
  const plainSet = new Set(plainInputs);
  const oh = new Map(Object.entries(onehot).map(([k, d]) => { const i = Number(k);
    if (!Number.isInteger(i) || plainSet.has(i) || !Array.isArray(d) || d.length !== 2 || !d.every(Number.isSafeInteger) || d[1] < d[0] || d[1] - d[0] > 255) throw new Error('onehot: { index: [lo, hi] } with at most 256 values');
    return [i, { lo: d[0], hi: d[1] }]; }));
  const inputs = Array.from({ length: arity ?? fn.length }, (_, i) => Object.assign(oh.has(i) ? new LSym('ohinput', [], oh.get(i)) : new LSym(plainSet.has(i) ? 'plain' : 'input', []), { index: i }));
  for (const i of oh.keys()) if (i >= inputs.length) throw new Error('onehot index out of range');
  const out = fn(...inputs);
  if (!(out instanceof LSym) || out.op === 'plain') throw new TypeError('function must return an encrypted value');
  if (out.onehot) throw new Error('returning a one-hot value as is: use x.map(v => v)');
  // topological order (iterative)
  const order = [], seen = new Set(), stack = [[out, 0]];
  while (stack.length) { const top = stack[stack.length - 1], [s, i] = top;
    if (i < s.args.length) { top[1]++; if (!seen.has(s.args[i])) stack.push([s.args[i], 0]); } else { stack.pop(); if (!seen.has(s)) { seen.add(s); order.push(s); } } }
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
        r = { depth: Math.max(a[0].depth, a[1].depth), clean: a[0].clean && a[1].clean, bcast: a[0].bcast && a[1].bcast }; break; }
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
  const levels = Math.max(2, depth + 1);
  if (levels > MAX_LEVELS) throw new Error(`program needs ${depth} levels of depth; at most ${MAX_LEVELS - 1} fit (N = 2^14, 128-bit security). Split it, or refresh through the key holder.`);
  for (const s of order) if (!['ohmap', 'ohmapoh', 'oh2', 'ohgen'].includes(s.op) && s.args.some((a) => a.onehot)) throw new Error('internal: one-hot value used directly');
  const plan = { levels, depth, usesSum, order, info, out, arity: inputs.length, plainInputs: [...plainSet], onehot: Object.fromEntries([...oh].map(([i, d]) => [i, [d.lo, d.hi]])) };
  plan.toJSON = () => { const id = new Map(order.map((s, i) => [s, i]));
    return { v: 1, kind: 'leveled', inputs: inputs.length, plainInputs: [...plainSet], onehot: plan.onehot, nodes: order.map((s) => {
      const o = { op: s.op, args: s.args.map((a) => id.get(a)) };
      if (s.op === 'input' || s.op === 'plain') o.index = s.index; if (s.op === 'scale' || s.op === 'addc') o.k = s.extra;
      if (s.op === 'lut') { o.lo = s.extra.lo; o.vals = Array.from(s.extra.vals); }
      if (s.op === 'ohmap' || s.op === 'oh2') o.vals = Array.from(s.extra.vals);
      if (s.op === 'ohmapoh' || s.op === 'ohgen') { o.vals = Array.from(s.extra.vals); o.out = [s.extra.lo, s.extra.hi]; }
      if (s.op === 'ohinput') o.index = s.index; return o; }) }; };
  return plan;
}
const ARITY = { input: 0, plain: 0, ohinput: 0, add: 2, sub: 2, mul: 2, scale: 1, addc: 1, lut: 1, sum: 1, ohmap: 1, oh2: 2, ohmapoh: 1, ohgen: 2 };
/** Rebuild a plan from toJSON() output (untrusted input: validated, then recompiled with the same checks). */
function fromJSON(j, { maxNodes = 2000 } = {}) {
  if (!j || j.v !== 1 || j.kind !== 'leveled' || !Number.isInteger(j.inputs) || j.inputs < 1 || j.inputs > 64 || !Array.isArray(j.nodes) || j.nodes.length < 1 || j.nodes.length > maxNodes) throw new Error('bad leveled plan');
  const plainInputs = j.plainInputs ?? []; if (!Array.isArray(plainInputs) || !plainInputs.every((i) => Number.isInteger(i) && i >= 0 && i < j.inputs)) throw new Error('bad plainInputs');
  const onehot = j.onehot ?? {}; if (typeof onehot !== 'object' || onehot === null || Array.isArray(onehot)) throw new Error('bad onehot');
  j.nodes.forEach((nd, i) => {
    if (!nd || typeof nd !== 'object' || typeof nd.op !== 'string' || !Object.hasOwn(ARITY, nd.op) || !Array.isArray(nd.args) || nd.args.length !== ARITY[nd.op] || !nd.args.every((a) => Number.isInteger(a) && a >= 0 && a < i)) throw new Error(`bad node ${i}`);
    if ((nd.op === 'input' || nd.op === 'plain' || nd.op === 'ohinput') && (!Number.isInteger(nd.index) || nd.index < 0 || nd.index >= j.inputs || (nd.op === 'plain') !== plainInputs.includes(nd.index) || (nd.op === 'ohinput') !== Object.hasOwn(onehot, String(nd.index)))) throw new Error(`bad input node ${i}`);
    if (['ohmap', 'oh2', 'ohmapoh', 'ohgen'].includes(nd.op) && (!Array.isArray(nd.vals) || !nd.vals.every((v) => Number.isInteger(v) && Math.abs(v) <= 32768))) throw new Error(`bad table at ${i}`);
    if ((nd.op === 'scale' || nd.op === 'addc') && !Number.isSafeInteger(nd.k)) throw new Error(`bad constant at ${i}`);
    if (nd.op === 'lut' && (!Number.isSafeInteger(nd.lo) || !Array.isArray(nd.vals) || nd.vals.length < 1 || nd.vals.length > 1025 || !nd.vals.every((v) => Number.isInteger(v) && Math.abs(v) <= 32768))) throw new Error(`bad table at ${i}`);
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
      } }
    return v[v.length - 1]; };
  return compileLeveled(fn, { arity: j.inputs, plainInputs, onehot });
}
// Wire formats (little endian). Keys: [u32 jsonLen][plan JSON][u32 evkLen][evk][u32 galLen][galois]
// Run request: [u32 count] then per input: [u8 kind 0 = encrypted, 1 = plaintext Int32][u32 length]
//   kind 0: [u32 blocks] then per block [u32 len][bytes];  kind 1: length * 4 bytes.
// Run reply: [u32 length][u32 blocks] then per block [u32 len][bytes].
const u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v); return b; };
function encodeKeys(plan, keys) { const js = Buffer.from(JSON.stringify(plan.toJSON())); const g = keys.galois ?? Buffer.alloc(0);
  return Buffer.concat([u32(js.length), js, u32(keys.evk.length), keys.evk, u32(g.length), g]); }
function reader(buf) { let o = 0; return { u8() { if (o + 1 > buf.length) throw new Error('short body'); return buf[o++]; },
  u32() { if (o + 4 > buf.length) throw new Error('short body'); const v = buf.readUInt32LE(o); o += 4; return v; },
  bytes(n) { if (o + n > buf.length) throw new Error('short body'); const b = buf.subarray(o, o + n); o += n; return b; }, done: () => o === buf.length }; }
function decodeKeys(buf, opts) { const r = reader(buf); const jl = r.u32(); if (jl > 1 << 20) throw new Error('plan too large');
  const plan = fromJSON(JSON.parse(r.bytes(jl).toString()), opts); const evk = r.bytes(r.u32()); const galois = r.bytes(r.u32());
  if (!r.done()) throw new Error('trailing bytes'); return { plan, keys: { levels: plan.levels, evk, galois: galois.length ? galois : null } }; }
// kind 3 = a stored input, by name: [u16 nameLen][name] (the server resolves it to a stored kind 0/2 input)
function encodeRun(plan, inputs) { const plain = new Set(plan.plainInputs); const parts = [u32(inputs.length)];
  inputs.forEach((x, i) => { if (x && typeof x.stored === 'string') { const nm = Buffer.from(x.stored); const l = Buffer.alloc(2); l.writeUInt16LE(nm.length); parts.push(Buffer.from([3]), l, nm); return; }
    if (x && x.onehot) { const lo = Buffer.alloc(4); lo.writeInt32LE(x.onehot.lo); parts.push(Buffer.from([2]), u32(x.length), lo, u32(x.parts.length));
      for (const p of x.parts) { parts.push(u32(p.blocks.length)); for (const b of p.blocks) parts.push(u32(b.length), b); } return; }
    if (plain.has(i)) { const a = Int32Array.from(x); parts.push(Buffer.from([1]), u32(a.length), Buffer.from(a.buffer, a.byteOffset, a.byteLength)); }
    else { parts.push(Buffer.from([0]), u32(x.length), u32(x.blocks.length)); for (const b of x.blocks) parts.push(u32(b.length), b); } });
  return Buffer.concat(parts); }
function decodeRun(buf, maxElems = 1 << 24, resolve = null) { const r = reader(buf); const k = r.u32(); if (k > 64) throw new Error('too many inputs'); const ins = [];
  for (let i = 0; i < k; i++) { const kind = r.u8();
    if (kind === 3) { if (!resolve) throw new Error('stored inputs are not available here'); const nl = r.u8() | (r.u8() << 8); const name = r.bytes(nl).toString();
      const one = decodeRun(Buffer.concat([u32(1), resolve(name)]), maxElems, null); ins.push(one[0]); continue; }
    const len = r.u32(); if (len < 1 || len > maxElems) throw new Error('bad length');
    if (kind === 1) { const b = r.bytes(len * 4); const a = new Int32Array(len); for (let j = 0; j < len; j++) a[j] = b.readInt32LE(4 * j); ins.push(a); }
    else if (kind === 2) { const lo = r.u32() | 0, k = r.u32(); if (k < 1 || k > 256) throw new Error('bad one-hot size'); const parts = [];
      for (let t = 0; t < k; t++) { const nb = r.u32(); if (nb !== Math.ceil(len / S)) throw new Error('bad block count'); const blocks = []; for (let j = 0; j < nb; j++) blocks.push(r.bytes(r.u32())); parts.push({ length: len, blocks }); }
      ins.push({ length: len, onehot: { lo, k }, parts }); }
    else if (kind === 0) { const nb = r.u32(); if (nb !== Math.ceil(len / S)) throw new Error('bad block count'); const blocks = []; for (let j = 0; j < nb; j++) blocks.push(r.bytes(r.u32())); ins.push({ length: len, blocks }); }
    else throw new Error('bad input kind'); }
  if (!r.done()) throw new Error('trailing bytes'); return ins; }
/** One input (encrypted, or one-hot encrypted) as bytes, for storing with PUT /leveled/col/<name>. */
function encodeInput(x) { if (!x || !(x.onehot || x.blocks)) throw new Error('encodeInput: an encrypted input'); return encodeRun({ plainInputs: [] }, [x]).subarray(4); }
/** Validates a stored input's structure (not its ciphertexts: those are checked when a plan uses them). */
function checkInput(buf, maxElems) { const v = decodeRun(Buffer.concat([u32(1), buf]), maxElems, null)[0]; if (!v.onehot && !v.blocks) throw new Error('stored inputs must be encrypted'); return v; }
function encodeOut(out) { const parts = [u32(out.length), u32(out.blocks.length)]; for (const b of out.blocks) parts.push(u32(b.length), b); return Buffer.concat(parts); }
function decodeOut(buf) { const r = reader(buf); const length = r.u32(), nb = r.u32(); if (nb !== Math.ceil(length / S)) throw new Error('bad reply');
  const blocks = []; for (let j = 0; j < nb; j++) blocks.push(r.bytes(r.u32())); if (!r.done()) throw new Error('trailing bytes'); return { length, blocks }; }

class LClient {
  constructor(plan) { this.plan = plan; this.ctx = n.lContext(plan.levels); }
  keys() { return { levels: this.plan.levels, evk: n.lEvk(this.ctx), galois: this.plan.usesSum ? n.lGaloisKeys(this.ctx) : null }; }
  encrypt(arr, { onehot } = {}) {
    if (onehot) { const [lo, hi] = onehot; const a = Int32Array.from(arr); for (const v of a) if (v < lo || v > hi) throw new Error(`one-hot value ${v} outside [${lo}, ${hi}]`);
      return { length: a.length, onehot: { lo, k: hi - lo + 1 }, parts: Array.from({ length: hi - lo + 1 }, (_, t) => this.encrypt(Int32Array.from(a, (v) => (v === lo + t ? 1 : 0)))) }; }
    const a = Int32Array.from(arr); const blocks = [];
    for (let o = 0; o < Math.max(a.length, 1); o += S) blocks.push(n.lSerialize(n.lEncrypt(this.ctx, a.subarray(o, Math.min(o + S, a.length)))));
    return { length: a.length, blocks }; }
  decrypt(enc) { const out = new Int32Array(enc.length);
    enc.blocks.forEach((b, i) => { const len = Math.min(S, enc.length - i * S); if (len > 0) out.set(n.lDecrypt(this.ctx, n.lDeserialize(this.ctx, b), len), i * S); }); return out; }
}

class LServer {
  constructor(plan, keys) {
    if (keys.levels !== plan.levels) throw new Error('keys were made for a different plan depth');
    this.plan = plan; this.ctx = n.lContext(plan.levels, true); this.evk = n.lLoadEvk(this.ctx, keys.evk);
    this.gk = plan.usesSum ? n.lLoadGaloisKeys(this.ctx, keys.galois) : null;
    this.full = new Map();
  }
  // Heavy native calls are yielded in batches ([[name, ...args], ...]); a driver answers them synchronously (run) or on
  // the libuv pool (runAsync: a batch runs concurrently, and so do independent nodes).
  // sum_p [x = p] * (sum_q vals[p][q] [y = q]) for block i: one lazy-relin dot
  *#dotTable(xo, yo, i, ka, kb, vals, rowSwitch) { const c = this.ctx, xs = [], gs = [], need = [];
    for (let p = 0; p < ka; p++) { const row = vals.subarray(p * kb, (p + 1) * kb); if (!row.some((v) => v !== 0)) continue;
      const nz = []; for (let q = 0; q < kb; q++) if (row[q] !== 0) nz.push(q);
      xs.push(xo[p][i]); if (nz.length === 1 && row[nz[0]] === 1) gs.push(yo[nz[0]][i]); // a lone 1 is the indicator itself
      else { need.push([gs.length, ['lLinComb', c, yo.map((q) => q[i]), row, 0, rowSwitch]]); gs.push(null); } }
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
  #const(v) { if (!this.full.has(v)) this.full.set(v, new Int32Array(S).fill(v)); return this.full.get(v); }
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
    const fresh = (x) => { if (n.lInfo(x).level !== plan.levels) throw new Error('inputs must be fresh encryptions for this plan'); return x; };
    switch (s.op) {
      case 'ohinput': { const e = args[s.index], d = plan.onehot[s.index];
        if (!e || !e.onehot || e.onehot.lo !== d[0] || e.onehot.k !== d[1] - d[0] + 1 || e.parts.length !== e.onehot.k) throw new Error(`input ${s.index} must be one-hot over [${d[0]}, ${d[1]}]`);
        for (const p of e.parts) if (!Array.isArray(p.blocks) || p.blocks.length !== nb) throw new Error('input block count mismatch');
        const flat = yield e.parts.flatMap((p) => p.blocks.map((b) => ['lDeserialize', c, b])); flat.forEach(fresh);
        return { oh: e.parts.map((_, t) => flat.slice(t * nb, (t + 1) * nb)), bcast: false }; }
      case 'input': { const e = args[s.index]; if (!e || !Array.isArray(e.blocks) || e.blocks.length !== nb) throw new Error('input block count mismatch');
        const blocks = yield e.blocks.map((b) => ['lDeserialize', c, b]); blocks.forEach(fresh); return { blocks, bcast: false }; }
      case 'plain': { const p = Int32Array.from(args[s.index]); return { plain: each(nb, (i) => { const q = new Int32Array(S); q.set(p.subarray(i * S, Math.min((i + 1) * S, len))); return n.lEncodePlain(c, q); }), bcast: false }; }
      case 'ohmap': return { blocks: yield each(nb, (i) => ['lLinComb', c, a[0].oh.map((p) => p[i]), s.extra.vals, 0, true]), bcast: false };
      case 'ohmapoh': { const { vals, lo, hi, sw } = s.extra; const k = hi - lo + 1; // sw: see the depth model
        const flat = yield each(k * nb, (z) => { const t = Math.floor(z / nb), i = z % nb; return ['lLinComb', c, a[0].oh.map((p) => p[i]), Int32Array.from(vals, (u) => (u === lo + t ? 1 : 0)), 0, sw]; });
        return { oh: each(k, (t) => flat.slice(t * nb, (t + 1) * nb)), bcast: false }; }
      case 'ohgen': { const { ka, kb, vals, lo, hi, rowSwitch } = s.extra; const k = hi - lo + 1;
        const flat = yield* self.#all(each(k * nb, (z) => { const t = Math.floor(z / nb), i = z % nb; return self.#dotTable(a[0].oh, a[1].oh, i, ka, kb, Int32Array.from(vals, (u) => (u === lo + t ? 1 : 0)), rowSwitch); }));
        return { oh: each(k, (t) => flat.slice(t * nb, (t + 1) * nb)), bcast: false }; }
      case 'oh2': { const { ka, kb, vals, rowSwitch } = s.extra; return { blocks: yield* self.#all(each(nb, (i) => self.#dotTable(a[0].oh, a[1].oh, i, ka, kb, vals, rowSwitch))), bcast: false }; }
      case 'add': case 'sub': { const fn = s.op === 'add' ? n.lAdd : n.lSub;
        if (a[0].plain || a[1].plain) throw new Error('add/sub with a plaintext array: not supported yet (use addc for constants)');
        const b = a[0].bcast && a[1].bcast; return { blocks: each(b ? 1 : nb, (i) => fn(c, blk(a[0], i), blk(a[1], i))), bcast: b }; }
      case 'mul': {
        if (a[0].plain || a[1].plain) { const [e, p] = a[0].plain ? [a[1], a[0]] : [a[0], a[1]]; return { blocks: each(nb, (i) => n.lMulPlain(c, blk(e, i), p.plain[i])), bcast: false }; }
        const b = a[0].bcast && a[1].bcast; return { blocks: yield each(b ? 1 : nb, (i) => ['lMul', c, blk(a[0], i), blk(a[1], i), this.evk]), bcast: b }; }
      case 'scale': return { blocks: a[0].blocks.map((x) => { const y = n.lMulScalar(c, x, s.extra); return Math.abs(s.extra) > 1 ? n.lModSwitch(c, y) : y; }), bcast: a[0].bcast };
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
  #output(o, len, nb) { const blocks = o.bcast ? Array.from({ length: nb }, () => o.blocks[0]) : o.blocks; return { length: len, blocks: blocks.map((b) => n.lSerialize(b)) }; }
  /** Evaluate the plan synchronously. */
  run(...args) {
    const { len, nb } = this.#prep(args), val = new Map(), st = {};
    for (const s of this.plan.order) { const g = this.#node(s, s.args.map((x) => val.get(x)), args, len, nb, st);
      let r = g.next(); while (!r.done) r = g.next(r.value.map(([f, ...xs]) => n[f](...xs))); val.set(s, r.value); }
    return this.#output(val.get(this.plan.out), len, nb);
  }
  /** Evaluate the plan with independent operations running concurrently on the libuv pool (UV_THREADPOOL_SIZE). */
  async runAsync(...args) {
    const { len, nb } = this.#prep(args), val = new Map(), st = {};
    for (const s of this.plan.order) val.set(s, (async () => {
      const g = this.#node(s, await Promise.all(s.args.map((x) => val.get(x))), args, len, nb, st);
      let r = g.next(); while (!r.done) r = g.next(await Promise.all(r.value.map(([f, ...xs]) => n[f + 'Async'](...xs)))); return r.value; })());
    // settle every node (no unhandled rejections), then report the first failure
    const all = await Promise.allSettled([...val.values()]); const bad = all.find((x) => x.status === 'rejected'); if (bad) throw bad.reason;
    return this.#output(await val.get(this.plan.out), len, nb);
  }
}

module.exports = { compileLeveled, fromJSON, select, table, ohDomain, encodeInput, checkInput, LClient, LServer, polyDepth, lutDepth, encodeKeys, decodeKeys, encodeRun, decodeRun, encodeOut, decodeOut };
