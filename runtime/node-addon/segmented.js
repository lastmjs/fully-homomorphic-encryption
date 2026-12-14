'use strict';
// Programs of any depth: split at refresh points into leveled segments of at most `maxDepth` levels each.
// Between segments the key holder decrypts the values that cross the cut and encrypts them afresh (about
// 120 ns per slot), so depth is unbounded at the cost of one round trip per segment. Each segment is an
// ordinary leveled plan (fusion, elision, its own keys), so it runs locally or over the /leveled routes.
//
//   const prog = compileSegmented((x) => { for (let i = 0; i < 6; i++) x = x.mul(x).add(i); return x; }, { maxDepth: 4 });
//   const client = new SegClient(prog);                       // keys for every segment
//   const servers = prog.segments.map((s, k) => new LServer(s.plan, client.keys(k)));
//   const out = await client.run([xs], (k, enc) => servers[k].runAsync(...enc));
const { LSym, compileLeveled, table, LClient, lutDepth, withT } = require('./leveled.js');

const LEAF = new Set(['input', 'plain', 'ohinput']);
// depth estimate of one op on the unfused graph (>= what compileLeveled will find after fusion)
function inc(s) {
  switch (s.op) {
    case 'mul': return s.args.some((a) => a.op === 'plain') ? 1 : 1;
    case 'scale': return Math.abs(s.extra) > 1 ? 1 : 0;
    case 'lut': return lutDepth(s.extra.vals.length);
    case 'sum': return 2; // + 1 when the padding must be masked
    case 'ohmap': case 'ohmapoh': return 1;
    case 'oh2': case 'ohgen': return 2;
    default: return 0; } }
// rebuild one node on new operands with the public LSym API (so the segment compiles with every check)
function rebuild(s, a) {
  const e = s.extra;
  switch (s.op) {
    case 'add': return a[0].add(a[1]); case 'sub': return a[0].sub(a[1]); case 'mul': return a[0].mul(a[1]);
    case 'scale': return a[0].mul(e); case 'addc': return a[0].add(e); case 'sum': return a[0].sum();
    case 'lut': return a[0].lut(e.lo, e.lo + e.vals.length - 1, (x) => e.vals[x - e.lo]);
    case 'ohmap': return a[0].map((u) => e.vals[u - a[0].extra.lo]);
    case 'ohmapoh': return a[0].map((u) => e.vals[u - a[0].extra.lo], [e.lo, e.hi]);
    case 'oh2': case 'ohgen': { const kb = a[1].extra.hi - a[1].extra.lo + 1;
      return table(a[0], a[1], (p, q) => e.vals[(p - a[0].extra.lo) * kb + (q - a[1].extra.lo)], s.op === 'ohgen' ? [e.lo, e.hi] : undefined); }
  }
  throw new Error(`cannot segment op ${s.op}`);
}

// deepest exact chain of worst-case products per plaintext modulus (bgv31 t_depth test: 12, 8, 6, 6), less a margin
const DEPTH_FOR_T = { 65537: 12, 163841: 7, 557057: 5, 786433: 5 };
function compileSegmented(fn, opts = {}) { const t = opts.t ?? 65537; const cap = DEPTH_FOR_T[t] ?? 4;
  return withT(t, () => compileSegmented1(fn, { ...opts, maxDepth: Math.min(opts.maxDepth ?? 6, cap) })); }
function compileSegmented1(fn, { arity, plainInputs = [], onehot = {}, maxDepth = 6, maxSegments = 64, t = 65537 } = {}) {
  if (!Number.isInteger(maxDepth) || maxDepth < 2 || maxDepth > 12) throw new Error('maxDepth: 2..12');
  const plainSet = new Set(plainInputs);
  const ohd = new Map(Object.entries(onehot).map(([k, d]) => [Number(k), d]));
  const n = arity ?? fn.length;
  const inputs = Array.from({ length: n }, (_, i) => Object.assign(ohd.has(i) ? new LSym('ohinput', [], { lo: ohd.get(i)[0], hi: ohd.get(i)[1] }) : new LSym(plainSet.has(i) ? 'plain' : 'input', []), { index: i }));
  const ret = fn(...inputs); const multi = Array.isArray(ret); const outs = multi ? ret : [ret];
  // topological order of the raw graph
  const order = [], seen = new Set();
  for (const o of outs) { const st = [[o, 0]];
    while (st.length) { const top = st[st.length - 1], [s, i] = top;
      if (i < s.args.length) { top[1]++; if (!seen.has(s.args[i])) st.push([s.args[i], 0]); } else { st.pop(); if (!seen.has(s)) { seen.add(s); order.push(s); } } } }
  // greedy segmentation: a node joins the latest segment of its operands; if its depth there would exceed
  // maxDepth, it starts the next segment (all its operands are refreshed, i.e. depth 0)
  const seg = new Map(), dep = new Map();
  for (const s of order) {
    if (LEAF.has(s.op)) continue;
    // digit k of a computed value: the key holder re-encodes it as one-hot during a refresh, so it is an input of
    // a segment after its operand's
    if (s.op === 'digits') { const a = s.args[0]; seg.set(s, LEAF.has(a.op) ? 0 : seg.get(a) + 1); dep.set(s, 0); continue; }
    let k = 0; for (const a of s.args) if (!LEAF.has(a.op)) k = Math.max(k, seg.get(a));
    const d = (kk) => Math.max(0, ...s.args.map((a) => (LEAF.has(a.op) || seg.get(a) < kk ? 0 : dep.get(a)))) + inc(s);
    let dd = d(k); if (dd > maxDepth) { k++; dd = d(k); }
    if (dd > maxDepth) throw new Error(`one operation (${s.op}) needs ${dd} levels: more than maxDepth ${maxDepth}`);
    seg.set(s, k); dep.set(s, dd);
  }
  const nseg = Math.max(1, ...[...seg.values()].map((k) => k + 1));
  if (nseg > maxSegments) throw new Error(`program needs ${nseg} segments (more than maxSegments ${maxSegments})`);
  // values that cross into segment k (computed earlier) and values each segment must hand back
  const outSet = new Set(outs); const needOut = Array.from({ length: nseg }, () => new Set());
  const segIns = Array.from({ length: nseg }, () => []); const addIn = (k, v) => { if (!segIns[k].includes(v)) segIns[k].push(v); };
  for (const s of order) { if (LEAF.has(s.op) || s.op === 'digits') continue; const k = seg.get(s);
    for (const a of s.args) { if (a.op === 'digits') { addIn(k, a); const b = a.args[0]; if (!LEAF.has(b.op)) needOut[seg.get(b)].add(b); continue; }
      if (LEAF.has(a.op)) addIn(k, a); else if (seg.get(a) < k) { addIn(k, a); needOut[seg.get(a)].add(a); } } }
  for (const o of outs) if (!LEAF.has(o.op)) needOut[seg.get(o)].add(o); else throw new Error('returning an input as is');
  const segments = [];
  for (let k = 0; k < nseg; k++) {
    const ins = segIns[k], outList = order.filter((s) => needOut[k].has(s));
    if (!outList.length) continue; // nothing needed from this segment (cannot happen for a connected graph)
    const crossOH = (v) => !LEAF.has(v.op) && v.onehot; // a one-hot value crossing a cut is refreshed as one-hot
    const segPlain = ins.map((v, i) => (v.op === 'plain' ? i : -1)).filter((i) => i >= 0);
    const segOH = Object.fromEntries(ins.map((v, i) => [i, v]).filter(([, v]) => v.op === 'ohinput' || v.op === 'digits' || crossOH(v)).map(([i, v]) => [i, [v.extra.lo, v.extra.hi]]));
    const body = order.filter((s) => seg.get(s) === k && s.op !== 'digits');
    const f = (...x) => { const val = new Map(ins.map((v, i) => [v, x[i]]));
      for (const s of body) val.set(s, rebuild(s, s.args.map((a) => val.get(a))));
      // one-hot values handed to a later segment travel as their value (the client re-encodes them)
      return outList.map((s) => (s.onehot ? val.get(s).map((u) => u) : val.get(s))); };
    const plan = compileLeveled(f, { arity: ins.length, plainInputs: segPlain, onehot: segOH, t });
    segments.push({ plan, ins, outs: outList });
  }
  return { t, segments, outs, multi, arity: n, plainInputs: [...plainSet], onehot: Object.fromEntries(ohd) };
}

/** Key holder for a segmented program: keys per segment; run() drives the segments, refreshing between them. */
class SegClient {
  /** masked: inputs can go up as offline masks (prepare) plus a few bits per value online (see LClient.mask). */
  /** packed: runs of at most packRows(k) rows go up as one ciphertext per segment (see LClient.encryptPacked). */
  constructor(prog, { masked = false, packed = false } = {}) { this.prog = prog; this.masked = !!masked; this.packed = !!packed;
    this.clients = prog.segments.map((s) => new LClient(s.plan, { masked, packed: packed && !s.plan.usesSum }));
    this.pool = prog.segments.map((s) => s.ins.map(() => [])); this.packPool = prog.segments.map(() => []); }
  /** Offline: masks for one later run over `length` rows (every encrypted input of every segment). Returns
   *  [{ segment, offline }] for the server (LServer.storeMask); the secrets stay here and are used up by run. */
  async prepare(length) { if (!this.masked) throw new Error('prepare: make the client with { masked: true }'); const out = [];
    for (let k = 0; k < this.prog.segments.length; k++) { const sg = this.prog.segments[k], cl = this.clients[k];
      // with { packed: true } a small run's segment takes one packed mask (one ciphertext) instead of one per input
      if (cl.packed && length <= cl.packRows()) { const m = await cl.maskPacked(length); this.packPool[k].push(m.secret); out.push({ segment: k, offline: m.offline }); continue; }
      for (let j = 0; j < sg.ins.length; j++) { const v = sg.ins[j]; if (v.op === 'plain') continue;
        const oh = v.op === 'digits' ? [v.extra.lo, v.extra.hi] : v.onehot ? [v.extra.lo, v.extra.hi] : null;
        const m = await cl.mask(length, oh ? { onehot: oh } : {}); this.pool[k][j].push(m.secret); out.push({ segment: k, offline: m.offline }); } }
    return out; }
  #enc(k, j, x, opts) { const q = this.pool[k][j]; while (q.length && (q[0].used || q[0].length !== x.length)) q.shift(); // a mask fits one length
    if (q.length) return this.clients[k].maskedInput(x, q.shift()); return this.clients[k].encryptAsync(x, opts); }
  keys(k) { return this.clients[k].keys(); }
  /** server(k, encryptedInputs) -> encrypted outputs of segment k (an array, as LServer.run returns for multi-output plans) */
  async run(inputs, server) {
    const { prog } = this; if (prog.prepare) inputs = prog.prepare(inputs);
    if (inputs.length !== prog.arity) throw new Error(`expected ${prog.arity} inputs`);
    const plainVal = new Map(); // node -> plaintext Int32Array (originals and every value handed back)
    const leaves = new Map(); // input nodes by index
    const isLeaf = (v) => v.index !== undefined && ['input', 'plain', 'ohinput'].includes(v.op);
    for (const s of prog.segments) for (const v of s.ins) { if (isLeaf(v)) leaves.set(v.index, v); if (v.op === 'digits' && isLeaf(v.args[0])) leaves.set(v.args[0].index, v.args[0]); }
    for (const [i, v] of leaves) plainVal.set(v, Int32Array.from(inputs[i]));
    let stats = { segments: prog.segments.length, refreshed: 0, ms: 0 };
    for (let k = 0; k < prog.segments.length; k++) { const sg = prog.segments[k], cl = this.clients[k];
      // each input's plaintext and kind; then one packed bundle (small runs) or one upload per input
      const vals = sg.ins.map((v) => {
        if (v.op === 'digits') { const src = plainVal.get(v.args[0]); if (!src) throw new Error('internal: missing value'); const { B, off, k: dk, lo: dl, hi: dh } = v.extra;
          stats.refreshed++; const p = B ** dk, dg = new Int32Array(src.length); for (let i = 0; i < src.length; i++) dg[i] = Math.floor((src[i] - off) / p) % B;
          return [dg, { onehot: [dl, dh] }]; }
        const x = plainVal.get(v); if (!x) throw new Error('internal: missing value');
        if (v.op === 'plain') return [x, null]; if (v.op === 'input') return [x, {}];
        if (v.onehot) { if (v.op !== 'ohinput') stats.refreshed++; return [x, { onehot: [v.extra.lo, v.extra.hi] }]; }
        stats.refreshed++; return [x, {}]; });
      const len = vals.length ? vals[0][0].length : 0;
      const pq = this.packPool[k]; while (pq.length && (pq[0].used || pq[0].length !== len)) pq.shift();
      const enc = cl.packed && len <= cl.packRows() ? (pq.length ? cl.maskedPackedInput(vals.map(([x]) => x), pq.shift()) : await cl.encryptPacked(...vals.map(([x]) => x)))
        : await Promise.all(vals.map(([x, o], j) => (o === null ? x : this.#enc(k, j, x, o))));
      const t0 = Date.now(); let res = await server(k, enc); stats.ms += Date.now() - t0;
      if (!sg.plan.multi) res = [res];
      const dec = cl.decrypt(res); sg.outs.forEach((s, i) => plainVal.set(s, dec[i]));
    }
    this.stats = stats;
    const r = prog.outs.map((o) => plainVal.get(o)); return prog.multi ? r : r[0];
  }
}
/**
 * Connect a key holder to a keyless server (examples/server.js /leveled routes): uploads each segment's keys once and
 * returns { run(columns) -> results, close() }. headers: e.g. { authorization: 'Bearer ...' } when the server wants a token.
 */
SegClient.prototype.connect = async function connect(baseUrl, { headers = {} } = {}) {
  const L = require('./leveled.js'); const base = baseUrl.replace(/\/$/, '');
  const req = async (method, p, body) => { const r = await fetch(base + p, { method, body, headers }); const b = Buffer.from(await r.arrayBuffer());
    if (!r.ok) throw new Error(`${method} ${p}: ${r.status} ${b.toString().slice(0, 200)}`); return b; };
  const ids = []; for (let k = 0; k < this.prog.segments.length; k++) ids.push((await req('POST', '/leveled/keys', L.encodeKeys(this.prog.segments[k].plan, this.keys(k)))).toString());
  const segs = this.prog.segments;
  return {
    /** offline: upload masks for one later run of `length` rows (with { masked: true }); run then sends a few bits per value */
    prepare: async (length) => { for (const { segment, offline } of await this.prepare(length)) await req('POST', `/leveled/mask/${ids[segment]}`, L.encodeMask(offline)); },
    run: (cols) => this.run(cols, async (k, enc) => L.decodeOut(await req('POST', `/leveled/run/${ids[k]}`, L.encodeRun(segs[k].plan, enc)))),
    close: async () => { for (const id of ids) await req('DELETE', `/leveled/keys/${id}`).catch(() => {}); },
  };
};
module.exports = { compileSegmented, SegClient };
