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
  #v(o) { if (o instanceof LSym) return o; if (Number.isSafeInteger(o)) return o; throw new TypeError('expected an encrypted value or a safe integer'); }
  add(o) { o = this.#v(o); return typeof o === 'number' ? new LSym('addc', [this], o) : new LSym('add', [this, o]); }
  sub(o) { o = this.#v(o); return typeof o === 'number' ? new LSym('addc', [this], -o) : new LSym('sub', [this, o]); }
  mul(o) { o = this.#v(o); return typeof o === 'number' ? new LSym('scale', [this], o) : new LSym('mul', [this, o]); }
  neg() { return new LSym('scale', [this], -1); }
  square() { return this.mul(this); }
  sum() { return new LSym('sum', [this]); }
  lut(lo, hi, f) {
    if (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi) || hi < lo || hi - lo > 1024) throw new Error('lut domain: integers lo <= hi, at most 1025 points');
    const vals = new Int32Array(hi - lo + 1);
    for (let i = 0; i < vals.length; i++) { const r = f(lo + i); const v = typeof r === 'boolean' ? +r : r; if (!Number.isSafeInteger(v)) throw new TypeError('lut: f must return integers or booleans'); vals[i] = ((v % T) + T) % T > T / 2 ? ((v % T) + T) % T - T : ((v % T) + T) % T; }
    return new LSym('lut', [this], { lo, vals });
  }
}
const select = (c, a, b) => c.mul(a.sub(b)).add(b);

function compileLeveled(fn, { arity, plainInputs = [] } = {}) {
  const plainSet = new Set(plainInputs);
  const inputs = Array.from({ length: arity ?? fn.length }, (_, i) => Object.assign(new LSym(plainSet.has(i) ? 'plain' : 'input', []), { index: i }));
  const out = fn(...inputs);
  if (!(out instanceof LSym) || out.op === 'plain') throw new TypeError('function must return an encrypted value');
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
  const plan = { levels, depth, usesSum, order, info, out, arity: inputs.length, plainInputs: [...plainSet] };
  plan.toJSON = () => { const id = new Map(order.map((s, i) => [s, i]));
    return { v: 1, kind: 'leveled', inputs: inputs.length, plainInputs: [...plainSet], nodes: order.map((s) => {
      const o = { op: s.op, args: s.args.map((a) => id.get(a)) };
      if (s.op === 'input' || s.op === 'plain') o.index = s.index; if (s.op === 'scale' || s.op === 'addc') o.k = s.extra;
      if (s.op === 'lut') { o.lo = s.extra.lo; o.vals = Array.from(s.extra.vals); } return o; }) }; };
  return plan;
}
const ARITY = { input: 0, plain: 0, add: 2, sub: 2, mul: 2, scale: 1, addc: 1, lut: 1, sum: 1 };
/** Rebuild a plan from toJSON() output (untrusted input: validated, then recompiled with the same checks). */
function fromJSON(j, { maxNodes = 2000 } = {}) {
  if (!j || j.v !== 1 || j.kind !== 'leveled' || !Number.isInteger(j.inputs) || j.inputs < 1 || j.inputs > 64 || !Array.isArray(j.nodes) || j.nodes.length < 1 || j.nodes.length > maxNodes) throw new Error('bad leveled plan');
  const plainInputs = j.plainInputs ?? []; if (!Array.isArray(plainInputs) || !plainInputs.every((i) => Number.isInteger(i) && i >= 0 && i < j.inputs)) throw new Error('bad plainInputs');
  j.nodes.forEach((nd, i) => {
    if (!nd || typeof nd !== 'object' || typeof nd.op !== 'string' || !Object.hasOwn(ARITY, nd.op) || !Array.isArray(nd.args) || nd.args.length !== ARITY[nd.op] || !nd.args.every((a) => Number.isInteger(a) && a >= 0 && a < i)) throw new Error(`bad node ${i}`);
    if ((nd.op === 'input' || nd.op === 'plain') && (!Number.isInteger(nd.index) || nd.index < 0 || nd.index >= j.inputs || (nd.op === 'plain') !== plainInputs.includes(nd.index))) throw new Error(`bad input node ${i}`);
    if ((nd.op === 'scale' || nd.op === 'addc') && !Number.isSafeInteger(nd.k)) throw new Error(`bad constant at ${i}`);
    if (nd.op === 'lut' && (!Number.isSafeInteger(nd.lo) || !Array.isArray(nd.vals) || nd.vals.length < 1 || nd.vals.length > 1025 || !nd.vals.every((v) => Number.isInteger(v) && Math.abs(v) <= 32768))) throw new Error(`bad table at ${i}`);
  });
  const fn = (...ins) => { const v = [];
    for (const nd of j.nodes) { const a = (k) => v[nd.args[k]];
      switch (nd.op) {
        case 'input': case 'plain': v.push(ins[nd.index]); break;
        case 'add': v.push(a(0).add(a(1))); break; case 'sub': v.push(a(0).sub(a(1))); break; case 'mul': v.push(a(0).mul(a(1))); break;
        case 'scale': v.push(a(0).mul(nd.k)); break; case 'addc': v.push(a(0).add(nd.k)); break;
        case 'lut': v.push(a(0).lut(nd.lo, nd.lo + nd.vals.length - 1, (x) => nd.vals[x - nd.lo])); break;
        case 'sum': v.push(a(0).sum()); break;
      } }
    return v[v.length - 1]; };
  return compileLeveled(fn, { arity: j.inputs, plainInputs });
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
function encodeRun(plan, inputs) { const plain = new Set(plan.plainInputs); const parts = [u32(inputs.length)];
  inputs.forEach((x, i) => { if (plain.has(i)) { const a = Int32Array.from(x); parts.push(Buffer.from([1]), u32(a.length), Buffer.from(a.buffer, a.byteOffset, a.byteLength)); }
    else { parts.push(Buffer.from([0]), u32(x.length), u32(x.blocks.length)); for (const b of x.blocks) parts.push(u32(b.length), b); } });
  return Buffer.concat(parts); }
function decodeRun(buf, maxElems = 1 << 24) { const r = reader(buf); const k = r.u32(); if (k > 64) throw new Error('too many inputs'); const ins = [];
  for (let i = 0; i < k; i++) { const kind = r.u8(), len = r.u32(); if (len < 1 || len > maxElems) throw new Error('bad length');
    if (kind === 1) { const b = r.bytes(len * 4); const a = new Int32Array(len); for (let j = 0; j < len; j++) a[j] = b.readInt32LE(4 * j); ins.push(a); }
    else if (kind === 0) { const nb = r.u32(); if (nb !== Math.ceil(len / S)) throw new Error('bad block count'); const blocks = []; for (let j = 0; j < nb; j++) blocks.push(r.bytes(r.u32())); ins.push({ length: len, blocks }); }
    else throw new Error('bad input kind'); }
  if (!r.done()) throw new Error('trailing bytes'); return ins; }
function encodeOut(out) { const parts = [u32(out.length), u32(out.blocks.length)]; for (const b of out.blocks) parts.push(u32(b.length), b); return Buffer.concat(parts); }
function decodeOut(buf) { const r = reader(buf); const length = r.u32(), nb = r.u32(); if (nb !== Math.ceil(length / S)) throw new Error('bad reply');
  const blocks = []; for (let j = 0; j < nb; j++) blocks.push(r.bytes(r.u32())); if (!r.done()) throw new Error('trailing bytes'); return { length, blocks }; }

class LClient {
  constructor(plan) { this.plan = plan; this.ctx = n.lContext(plan.levels); }
  keys() { return { levels: this.plan.levels, evk: n.lEvk(this.ctx), galois: this.plan.usesSum ? n.lGaloisKeys(this.ctx) : null }; }
  encrypt(arr) { const a = Int32Array.from(arr); const blocks = [];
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
  #const(v) { if (!this.full.has(v)) this.full.set(v, new Int32Array(S).fill(v)); return this.full.get(v); }
  run(...args) {
    const { plan } = this; if (args.length !== plan.arity) throw new Error(`expected ${plan.arity} inputs`);
    const plain = new Set(plan.plainInputs); let len = null;
    for (let i = 0; i < args.length; i++) { const l = plain.has(i) ? args[i].length : args[i].length;
      if (!Number.isSafeInteger(l) || l < 1) throw new Error('bad input length'); if (len !== null && l !== len) throw new Error('all inputs must have the same length'); len = l; }
    const nb = Math.ceil(len / S), val = new Map(), c = this.ctx;
    const blk = (v, i) => (v.bcast ? v.blocks[0] : v.blocks[i]);
    const map2 = (x, y, f) => ({ blocks: Array.from({ length: x.bcast && y.bcast ? 1 : nb }, (_, i) => f(blk(x, i), blk(y, i))), bcast: x.bcast && y.bcast });
    const map1 = (x, f) => ({ blocks: x.blocks.map(f), bcast: x.bcast });
    let mask = null;
    for (const s of plan.order) {
      const a = s.args.map((x) => val.get(x)); let r;
      switch (s.op) {
        case 'input': { const e = args[s.index]; if (!Array.isArray(e.blocks) || e.blocks.length !== nb) throw new Error('input block count mismatch');
          r = { blocks: e.blocks.map((b) => n.lDeserialize(c, b)), bcast: false }; for (const b of r.blocks) if (n.lInfo(b).level !== plan.levels) throw new Error('inputs must be fresh encryptions for this plan'); break; }
        case 'plain': { const p = Int32Array.from(args[s.index]); r = { plain: Array.from({ length: nb }, (_, i) => { const q = new Int32Array(S); q.set(p.subarray(i * S, Math.min((i + 1) * S, len))); return n.lEncodePlain(c, q); }), bcast: false }; break; }
        case 'add': case 'sub': {
          const fn = s.op === 'add' ? n.lAdd : n.lSub;
          if (a[0].plain || a[1].plain) throw new Error('add/sub with a plaintext array: not supported yet (use addc for constants)');
          r = map2(a[0], a[1], (x, y) => fn(c, x, y)); break; }
        case 'mul': {
          if (a[0].plain || a[1].plain) { const [e, p] = a[0].plain ? [a[1], a[0]] : [a[0], a[1]]; r = { blocks: Array.from({ length: nb }, (_, i) => n.lMulPlain(c, blk(e, i), p.plain[i])), bcast: false }; }
          else r = map2(a[0], a[1], (x, y) => n.lMul(c, x, y, this.evk)); break; }
        case 'scale': r = map1(a[0], (x) => { const y = n.lMulScalar(c, x, s.extra); return Math.abs(s.extra) > 1 ? n.lModSwitch(c, y) : y; }); break;
        case 'addc': r = map1(a[0], (x) => n.lAddPlain(c, x, this.#const(s.extra))); break;
        case 'lut': r = map1(a[0], (x) => n.lLut(c, x, s.extra.lo, s.extra.vals, this.evk)); break;
        case 'sum': {
          let blocks = a[0].blocks;
          if (plan.info.get(s).mask && len % S !== 0) { // zero the padding slots of the last block (one level, like the plan assumed)
            if (!mask) { const m = new Int32Array(S); m.fill(1, 0, len - (nb - 1) * S); mask = n.lEncodePlain(c, m); }
            const one = n.lEncodePlain(c, this.#const(1));
            blocks = blocks.map((b, i) => n.lMulPlain(c, b, i === nb - 1 ? mask : one));
          }
          let tot = null; for (const b of blocks) { const t = n.lSumSlots(c, b, this.gk); tot = tot ? n.lAdd(c, tot, t) : t; }
          r = { blocks: [n.lModSwitch(c, tot)], bcast: true }; break; }
      }
      val.set(s, r);
    }
    const o = val.get(plan.out);
    const blocks = o.bcast ? Array.from({ length: nb }, () => o.blocks[0]) : o.blocks;
    return { length: len, blocks: blocks.map((b) => n.lSerialize(b)) };
  }
}

module.exports = { compileLeveled, fromJSON, select, LClient, LServer, polyDepth, lutDepth, encodeKeys, decodeKeys, encodeRun, decodeRun, encodeOut, decodeOut };
