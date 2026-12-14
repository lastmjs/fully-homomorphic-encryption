// Ergonomic JS layer over fhe31.node. Single-user model: the same process (or the key holder) creates a
// Client to encrypt/decrypt; a Server needs no key and works on EncryptedArray values or their bytes.
//
//   const { Client, Server } = require('./index.js');
//   const client = new Client();
//   const x = client.encrypt([1, 2, 3]), y = client.encrypt([4, 5, 6]);
//   const server = new Server();
//   const r = server.dot(x, y);              // EncryptedScalar (degree 2, slots sum to the answer)
//   client.decrypt(r)                         // -> 32
//
// Values are integers modulo the build's plaintext modulus (65537 by default), returned centered.
const native = require('./fhe31.node');
let inited = false;
function init() { if (!inited) { native.init(); inited = true; } }

class EncryptedArray {
  constructor(handle, length, fresh = false) { this.handle = handle; this.length = length; this.fresh = fresh; }
  toBytes() { return this.fresh ? native.serializeSeeded(this.handle) : native.serialize(this.handle); }
  static fromBytes(buf, seeded) {
    init(); const h = seeded ? native.deserializeSeeded(buf) : native.deserialize(buf);
    return new EncryptedArray(h, native.info(h).length, false);
  }
  /** { length, blocks } as recorded in the ciphertext. */
  info() { return native.info(this.handle); }
}
/** A plaintext vector encoded once for reuse in mulPlain/addPlain (keyless; server-side). */
class EncodedPlain { constructor(handle, length) { this.handle = handle; this.length = length; } }
class EncryptedScalar { constructor(handle) { this.handle = handle; } toBytes() { return native.serialize(this.handle); } }

const toInt32 = (v) => {
  if (v instanceof Int32Array) return v;
  if (Array.isArray(v) || ArrayBuffer.isView(v)) return Int32Array.from(v);
  throw new TypeError('expected an array of integers or an EncodedPlain');
};

class Client {
  /** new Client() uses a fresh key (or this thread's existing one); new Client({ key }) loads an exported key
   *  (Buffer, or a path to a file written by saveKey). */
  constructor({ key } = {}) {
    if (key === undefined) { init(); return; }
    const bytes = typeof key === 'string' ? require('fs').readFileSync(key) : key;
    native.init(bytes); inited = true;
  }
  /** The secret key. Anyone holding it can decrypt everything encrypted under it. */
  exportKey() { return native.exportKey(); }
  /** Write the key to a new file readable only by its owner (mode 0600); refuses to overwrite. */
  saveKey(path) { require('fs').writeFileSync(path, native.exportKey(), { mode: 0o600, flag: 'wx' }); }
  encrypt(values) { const a = toInt32(values); return new EncryptedArray(native.encrypt(a), a.length, true); }
  decrypt(enc) {
    if (enc instanceof EncryptedScalar) return native.decryptTotal(enc.handle);
    const out = native.decrypt(enc.handle); return enc.length === undefined ? out : out.subarray(0, enc.length);
  }
  /// Client-aided refresh: decrypt and re-encrypt (fresh, degree 1). Single-user model: the key holder is online.
  refresh(enc) { return this.encrypt(this.decrypt(enc)); }
}

class Server {
  constructor() { init(); }
  /** Build parameters { slots, t, ell } (for planning). */
  params() { return native.params(); }
  add(a, b) { return new EncryptedArray(native.add(a.handle, b.handle), a.length); }
  mul(a, b) { return new EncryptedArray(native.mul(a.handle, b.handle), a.length); }
  scale(a, k) { return new EncryptedArray(native.mulScalar(a.handle, k), a.length); }
  shift(a, k) { return new EncryptedArray(native.addScalar(a.handle, k), a.length); }
  affine(a, k, c) { return new EncryptedArray(native.affine(a.handle, k, c), a.length); }
  encodePlain(p) { const v = toInt32(p); return new EncodedPlain(native.encodePlain(v), v.length); }
  mulPlain(a, p) { return new EncryptedArray(native.mulPlain(a.handle, p instanceof EncodedPlain ? p.handle : toInt32(p)), a.length); }
  addPlain(a, p) { return new EncryptedArray(native.addPlain(a.handle, p instanceof EncodedPlain ? p.handle : toInt32(p)), a.length); }
  mulAny(a, b) { return new EncryptedArray(native.mulAny(a.handle, b.handle), a.length); }
  sum(a) { return new EncryptedScalar(native.sum(a.handle)); }
  dot(a, b) { return new EncryptedScalar(native.dot(a.handle, b.handle)); }
}

module.exports = { Client, Server, EncryptedArray, EncryptedScalar, EncodedPlain };
