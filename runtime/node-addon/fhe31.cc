// Node.js N-API binding over the bgv31 Rust backend (secret-key RNS-BGV, N = 2^14, t = 65537,
// three 31-bit primes). Same API shape as fhe.cc. sum/dot return a ciphertext whose slots sum to the
// result; decryptTotal() finishes on the key holder's side (no relinearization or rotations needed).
// NAPI_EXPERIMENTAL: lets the ciphertext finalizer be a "basic" finalizer (no JS calls) that Node runs
// synchronously during GC, instead of deferring it to the event loop; otherwise a synchronous loop of
// operations never frees native memory. Consequence: the binary targets the Node release it was built with
// (experimental Node-API version), so rebuild per Node version (build31.sh does).
#define NAPI_EXPERIMENTAL
#include <node_api.h>
#include <cstdint>
#include <cstddef>
#include <vector>
#include <functional>
#include <string>
extern "C" {
struct Ctx; struct EVec;
Ctx* bgv_new(); uint32_t bgv_param_t(); uint32_t bgv_param_ell(); Ctx* bgv_new_from_key(const uint8_t*, size_t); uint8_t* bgv_export_key(const Ctx*, size_t*); void bgv_free_ctx(Ctx*); EVec* bgv_encrypt(Ctx*, const int32_t*, size_t); void bgv_free(EVec*); size_t bgv_len(const EVec*); size_t bgv_bytes(const EVec*); size_t bgv_nblocks(const EVec*);
EVec* bgv_add(const Ctx*, const EVec*, const EVec*); EVec* bgv_sum(const Ctx*, const EVec*); EVec* bgv_dot(const Ctx*, const EVec*, const EVec*);
EVec* bgv_mul(const Ctx*, const EVec*, const EVec*); EVec* bgv_mul_plain(const Ctx*, const EVec*, const int32_t*, size_t); EVec* bgv_add_plain(const Ctx*, const EVec*, const int32_t*, size_t);
EVec* bgv_mul_scalar(const Ctx*, const EVec*, int64_t); EVec* bgv_add_scalar(const Ctx*, const EVec*, int64_t);
EVec* bgv_affine_scalar(const Ctx*, const EVec*, int64_t, int64_t);
uint8_t* bgv_serialize(const EVec*, size_t*); void bgv_free_bytes(uint8_t*, size_t); EVec* bgv_deserialize(const Ctx*, const uint8_t*, size_t);
uint8_t* bgv_serialize_seeded(const EVec*, size_t*); EVec* bgv_deserialize_seeded(const Ctx*, const uint8_t*, size_t);
EVec* bgv_mul_any(const Ctx*, const EVec*, const EVec*);
struct PVec; PVec* bgv_encode_plain(const Ctx*, const int32_t*, size_t); void bgv_free_plain(PVec*); size_t bgv_plain_bytes(const PVec*);
EVec* bgv_mul_plain_enc(const Ctx*, const EVec*, const PVec*); EVec* bgv_add_plain_enc(const Ctx*, const EVec*, const PVec*);
bool bgv_decrypt(const Ctx*, const EVec*, int32_t*); int64_t bgv_decrypt_total(const Ctx*, const EVec*, bool*);
// leveled BGV (relinearization + modulus switching; one block of up to 16384 slots per ciphertext)
struct LCtx; struct LCt; struct Evk;
LCtx* lbgv_new(uint32_t); LCtx* lbgv_new_public(uint32_t); LCtx* lbgv_new_t(uint32_t, uint32_t, bool); uint32_t lbgv_t(const LCtx*); LCtx* lbgv_new_from_key(const uint8_t*, size_t); void lbgv_free_ctx(LCtx*); uint32_t lbgv_levels(const LCtx*);
uint8_t* lbgv_export_key(const LCtx*, size_t*); uint8_t* lbgv_evk(LCtx*, size_t*); Evk* lbgv_load_evk(const LCtx*, const uint8_t*, size_t); void lbgv_free_evk(Evk*);
LCt* lbgv_encrypt(LCtx*, const int32_t*, size_t); bool lbgv_decrypt(const LCtx*, const LCt*, int32_t*, size_t); void lbgv_free(LCt*);
uint32_t lbgv_level(const LCt*); uint32_t lbgv_parts(const LCt*);
struct LPlain; LPlain* lbgv_encode_plain(const LCtx*, const int32_t*, size_t); void lbgv_free_plain(LPlain*); size_t lbgv_plain_bytes(const LPlain*);
bool lbgv_mat_small(const LCtx*, const LCt* const*, size_t, const int32_t*, size_t, LCt**); bool lbgv_shift_onehot(const LCtx*, const LCt* const*, size_t, const int32_t*, size_t, LCt**); LCt* lbgv_mul_plain(const LCtx*, const LCt*, const LPlain*); LCt* lbgv_add_plain(const LCtx*, const LCt*, const int32_t*, size_t); LCt* lbgv_dot_plain(const LCtx*, const LCt* const*, const LPlain* const*, size_t);
struct GKeys; uint8_t* lbgv_galois_keys(LCtx*, size_t*); GKeys* lbgv_load_galois(const LCtx*, const uint8_t*, size_t); void lbgv_free_galois(GKeys*); LCt* lbgv_sum_slots(const LCtx*, const LCt*, const GKeys*);
bool lbgv_slot_orbit(const LCtx*, uint32_t*); uint8_t* lbgv_galois_keys_for(LCtx*, const uint32_t*, size_t, size_t*); LCt* lbgv_rotate(const LCtx*, const LCt*, const GKeys*, uint32_t); bool lbgv_rotate_hoisted(const LCtx*, const LCt*, const GKeys*, const uint32_t*, size_t, bool, LCt**);
LCt* lbgv_poly(const LCtx*, const LCt*, const int32_t*, size_t, const Evk*); LCt* lbgv_lut(const LCtx*, const LCt*, int64_t, const int32_t*, size_t, const Evk*);
LCt* lbgv_mul_scalar(const LCtx*, const LCt*, int64_t); LCt* lbgv_mod_switch(const LCtx*, const LCt*); LCt* lbgv_mod_switch_keep(const LCtx*, const LCt*, size_t, bool); LCt* lbgv_mul_raw(const LCtx*, const LCt*, const LCt*); LCt* lbgv_lin_comb(const LCtx*, const LCt* const*, const int32_t*, size_t, int64_t, bool); LCt* lbgv_sub(const LCtx*, const LCt*, const LCt*);
LCt* lbgv_mul(const LCtx*, const LCt*, const LCt*, const Evk*); LCt* lbgv_dot(const LCtx*, const LCt* const*, const LCt* const*, size_t, const Evk*); LCt* lbgv_add(const LCtx*, const LCt*, const LCt*);
uint8_t* lbgv_serialize(const LCt*, size_t*); uint8_t* lbgv_encrypt_bytes(const LCtx*, const int32_t*, size_t, size_t*); LCt* lbgv_deserialize(const LCtx*, const uint8_t*, size_t);
}
// One context (key + RNG) per JS thread: worker_threads each get their own, so no RNG state is shared
// across threads. (Ciphertexts can't cross workers anyway: externals are per-environment.)
static thread_local Ctx* G = nullptr;
static const napi_type_tag EVEC_TAG = {0x6267763331657663ULL, 0x8f1d2c3b4a596877ULL};
static const napi_type_tag PVEC_TAG = {0x6267763331707663ULL, 0x1c2d3e4f5a6b7c8dULL};
static napi_value err(napi_env env, const char* m) { napi_throw_error(env, nullptr, m); return nullptr; }
// Tell V8 how much native memory each ciphertext holds, so GC runs before memory balloons.
static void fin(node_api_basic_env env, void* d, void* hint) { int64_t adj; napi_adjust_external_memory(env, -static_cast<int64_t>(reinterpret_cast<size_t>(hint)), &adj); bgv_free(static_cast<EVec*>(d)); }
static napi_value wrap(napi_env env, EVec* v) {
    if (!v) return err(env, "operation rejected (mismatched lengths, unsupported degree, or not initialized)");
    size_t bytes = bgv_bytes(v); napi_value r;
    if (napi_create_external(env, v, fin, reinterpret_cast<void*>(bytes), &r) != napi_ok) { bgv_free(v); return err(env, "external"); }
    int64_t adj; napi_adjust_external_memory(env, static_cast<int64_t>(bytes), &adj);
    if (napi_type_tag_object(env, r, &EVEC_TAG) != napi_ok) return err(env, "tag"); return r; }
// Only externals created by this addon are accepted (type tag), so foreign externals can't be cast to EVec*.
static EVec* arg(napi_env env, napi_value x) {
    bool ok = false; if (napi_check_object_type_tag(env, x, &EVEC_TAG, &ok) != napi_ok || !ok) return nullptr;
    void* d = nullptr; if (napi_get_value_external(env, x, &d) != napi_ok) return nullptr; return static_cast<EVec*>(d); }
static size_t args(napi_env env, napi_callback_info info, napi_value* a, size_t n) { size_t argc = n; napi_get_cb_info(env, info, &argc, a, nullptr, nullptr); return argc; }

// init() creates a fresh random key (once per thread); init(keyBytes) loads an exported key, replacing the current one.
static napi_value Init(napi_env env, napi_callback_info info) {
    napi_value a[1]; size_t argc = args(env, info, a, 1); napi_valuetype ty = napi_undefined; if (argc >= 1) napi_typeof(env, a[0], &ty);
    if (argc >= 1 && ty != napi_undefined && ty != napi_null) {
        void* d; size_t n; bool isbuf = false; napi_is_buffer(env, a[0], &isbuf);
        if (isbuf) { if (napi_get_buffer_info(env, a[0], &d, &n) != napi_ok) return err(env, "bad key buffer"); }
        else { napi_typedarray_type t; napi_value ab; size_t off; if (napi_get_typedarray_info(env, a[0], &t, &n, &d, &ab, &off) != napi_ok || t != napi_uint8_array) return err(env, "init(key) expects a Buffer or Uint8Array"); }
        Ctx* c = bgv_new_from_key(static_cast<uint8_t*>(d), n); if (!c) return err(env, "invalid key (or a key for different parameters)");
        if (G) bgv_free_ctx(G); G = c;
    } else if (!G) G = bgv_new(); napi_value o, v; napi_create_object(env, &o); napi_create_uint32(env, 16384, &v); napi_set_named_property(env, o, "slots", v); return o; }
static napi_value ExportKey(napi_env env, napi_callback_info) {
    if (!G) return err(env, "call init first"); size_t n = 0; uint8_t* p = bgv_export_key(G, &n); if (!p) return err(env, "export failed");
    napi_value buf; void* d; napi_status st = napi_create_buffer_copy(env, n, p, &d, &buf);
    for (size_t i = 0; i < n; i++) reinterpret_cast<volatile uint8_t*>(p)[i] = 0; bgv_free_bytes(p, n);
    if (st != napi_ok) return err(env, "buffer"); return buf;
}
static napi_value Info(napi_env env, napi_callback_info info) {
    napi_value a[1]; if (args(env, info, a, 1) < 1) return err(env, "info(x)"); EVec* x = arg(env, a[0]); if (!x) return err(env, "info expects an encrypted vector");
    napi_value o, v; napi_create_object(env, &o);
    napi_create_double(env, static_cast<double>(bgv_len(x)), &v); napi_set_named_property(env, o, "length", v);
    napi_create_double(env, static_cast<double>(bgv_nblocks(x)), &v); napi_set_named_property(env, o, "blocks", v);
    return o;
}
static napi_value Params(napi_env env, napi_callback_info) {
    napi_value o, v; napi_create_object(env, &o);
    napi_create_uint32(env, 16384, &v); napi_set_named_property(env, o, "slots", v);
    napi_create_uint32(env, bgv_param_t(), &v); napi_set_named_property(env, o, "t", v);
    napi_create_uint32(env, bgv_param_ell(), &v); napi_set_named_property(env, o, "ell", v);
    return o;
}
static napi_value Encrypt(napi_env env, napi_callback_info info) {
    if (!G) return err(env, "call init first"); napi_value a[1];
    napi_typedarray_type t; size_t len; void* data; napi_value ab; size_t off;
    if (args(env, info, a, 1) < 1 || napi_get_typedarray_info(env, a[0], &t, &len, &data, &ab, &off) != napi_ok || t != napi_int32_array) return err(env, "encrypt expects an Int32Array");
    return wrap(env, bgv_encrypt(G, static_cast<int32_t*>(data), len));
}
static napi_value Add(napi_env env, napi_callback_info info) { napi_value a[2]; if (args(env, info, a, 2) < 2) return err(env, "add(x, y)"); EVec *x = arg(env, a[0]), *y = arg(env, a[1]); if (!x || !y) return err(env, "add expects encrypted vectors"); return wrap(env, bgv_add(G, x, y)); }
static napi_value Dot(napi_env env, napi_callback_info info) { napi_value a[2]; if (args(env, info, a, 2) < 2) return err(env, "dot(x, y)"); EVec *x = arg(env, a[0]), *y = arg(env, a[1]); if (!x || !y) return err(env, "dot expects encrypted vectors"); return wrap(env, bgv_dot(G, x, y)); }
static napi_value Mul(napi_env env, napi_callback_info info) { napi_value a[2]; if (args(env, info, a, 2) < 2) return err(env, "mul(x, y)"); EVec *x = arg(env, a[0]), *y = arg(env, a[1]); if (!x || !y) return err(env, "mul expects encrypted vectors"); return wrap(env, bgv_mul(G, x, y)); }
static void finPlain(node_api_basic_env env, void* d, void* hint) { int64_t adj; napi_adjust_external_memory(env, -static_cast<int64_t>(reinterpret_cast<size_t>(hint)), &adj); bgv_free_plain(static_cast<PVec*>(d)); }
static PVec* parg(napi_env env, napi_value x) {
    bool ok = false; if (napi_check_object_type_tag(env, x, &PVEC_TAG, &ok) != napi_ok || !ok) return nullptr;
    void* d = nullptr; if (napi_get_value_external(env, x, &d) != napi_ok) return nullptr; return static_cast<PVec*>(d); }
static napi_value EncodePlain(napi_env env, napi_callback_info info) {
    if (!G) return err(env, "call init first"); napi_value a[1];
    napi_typedarray_type t; size_t len; void* data; napi_value ab; size_t off;
    if (args(env, info, a, 1) < 1 || napi_get_typedarray_info(env, a[0], &t, &len, &data, &ab, &off) != napi_ok || t != napi_int32_array) return err(env, "encodePlain expects an Int32Array");
    PVec* p = bgv_encode_plain(G, static_cast<int32_t*>(data), len); if (!p) return err(env, "encode failed");
    size_t bytes = bgv_plain_bytes(p); napi_value r;
    if (napi_create_external(env, p, finPlain, reinterpret_cast<void*>(bytes), &r) != napi_ok) { bgv_free_plain(p); return err(env, "external"); }
    int64_t adj; napi_adjust_external_memory(env, static_cast<int64_t>(bytes), &adj);
    if (napi_type_tag_object(env, r, &PVEC_TAG) != napi_ok) return err(env, "tag"); return r;
}
template <class F, class G2> static napi_value PlainOp(napi_env env, napi_callback_info info, F f, G2 fenc) {
    napi_value a[2]; if (args(env, info, a, 2) < 2) return err(env, "expects (encrypted, Int32Array or encoded plaintext)"); EVec* x = arg(env, a[0]); if (!x) return err(env, "first argument must be encrypted");
    if (PVec* p = parg(env, a[1])) return wrap(env, fenc(x, p));
    napi_typedarray_type t; size_t len; void* data; napi_value ab; size_t off;
    if (napi_get_typedarray_info(env, a[1], &t, &len, &data, &ab, &off) != napi_ok || t != napi_int32_array) return err(env, "second argument must be an Int32Array");
    return wrap(env, f(x, static_cast<int32_t*>(data), len));
}
static napi_value MulPlain(napi_env env, napi_callback_info info) { return PlainOp(env, info, [](EVec* x, int32_t* p, size_t n) { return bgv_mul_plain(G, x, p, n); }, [](EVec* x, PVec* p) { return bgv_mul_plain_enc(G, x, p); }); }
static napi_value AddPlain(napi_env env, napi_callback_info info) { return PlainOp(env, info, [](EVec* x, int32_t* p, size_t n) { return bgv_add_plain(G, x, p, n); }, [](EVec* x, PVec* p) { return bgv_add_plain_enc(G, x, p); }); }
template <class F> static napi_value ScalarOp(napi_env env, napi_callback_info info, F f) {
    napi_value a[2]; if (args(env, info, a, 2) < 2) return err(env, "expects (encrypted, number)"); EVec* x = arg(env, a[0]); if (!x) return err(env, "first argument must be encrypted");
    int64_t k; if (napi_get_value_int64(env, a[1], &k) != napi_ok) return err(env, "second argument must be a number"); return wrap(env, f(x, k));
}
static napi_value MulScalar(napi_env env, napi_callback_info info) { return ScalarOp(env, info, [](EVec* x, int64_t k) { return bgv_mul_scalar(G, x, k); }); }
static napi_value AddScalar(napi_env env, napi_callback_info info) { return ScalarOp(env, info, [](EVec* x, int64_t k) { return bgv_add_scalar(G, x, k); }); }
static napi_value Affine(napi_env env, napi_callback_info info) {
    napi_value a[3]; if (args(env, info, a, 3) < 3) return err(env, "affine(x, a, b)"); EVec* x = arg(env, a[0]); if (!x) return err(env, "first argument must be encrypted");
    int64_t p, q; if (napi_get_value_int64(env, a[1], &p) != napi_ok || napi_get_value_int64(env, a[2], &q) != napi_ok) return err(env, "a and b must be numbers");
    return wrap(env, bgv_affine_scalar(G, x, p, q));
}
static void freeBytes(node_api_basic_env, void* d, void* hint) { bgv_free_bytes(static_cast<uint8_t*>(d), reinterpret_cast<size_t>(hint)); }
template <bool SEEDED> static napi_value SerializeT(napi_env env, napi_callback_info info) {
    napi_value a[1]; if (args(env, info, a, 1) < 1) return err(env, "serialize(x)"); EVec* x = arg(env, a[0]); if (!x) return err(env, "serialize expects an encrypted vector");
    size_t n = 0; uint8_t* p = SEEDED ? bgv_serialize_seeded(x, &n) : bgv_serialize(x, &n); if (!p) return err(env, "seeded form exists only for fresh encryptions"); napi_value buf;
    if (napi_create_external_buffer(env, n, p, freeBytes, reinterpret_cast<void*>(n), &buf) != napi_ok) {
        // runtimes that forbid external buffers: copy instead
        void* d; if (napi_create_buffer_copy(env, n, p, &d, &buf) != napi_ok) { bgv_free_bytes(p, n); return err(env, "buffer"); } bgv_free_bytes(p, n); }
    return buf;
}
template <bool SEEDED> static napi_value DeserializeT(napi_env env, napi_callback_info info) {
    if (!G) return err(env, "call init first"); napi_value a[1]; if (args(env, info, a, 1) < 1) return err(env, "deserialize(bytes)");
    void* d; size_t n; bool isbuf = false; napi_is_buffer(env, a[0], &isbuf);
    if (isbuf) { if (napi_get_buffer_info(env, a[0], &d, &n) != napi_ok) return err(env, "bad buffer"); }
    else { napi_typedarray_type t; napi_value ab; size_t off; if (napi_get_typedarray_info(env, a[0], &t, &n, &d, &ab, &off) != napi_ok || t != napi_uint8_array) return err(env, "deserialize expects a Buffer or Uint8Array"); }
    EVec* v = SEEDED ? bgv_deserialize_seeded(G, static_cast<uint8_t*>(d), n) : bgv_deserialize(G, static_cast<uint8_t*>(d), n); if (!v) return err(env, "invalid or mismatched ciphertext bytes"); return wrap(env, v);
}
static napi_value MulAny(napi_env env, napi_callback_info info) { napi_value a[2]; if (args(env, info, a, 2) < 2) return err(env, "mulAny(x, y)"); EVec *x = arg(env, a[0]), *y = arg(env, a[1]); if (!x || !y) return err(env, "mulAny expects encrypted vectors"); return wrap(env, bgv_mul_any(G, x, y)); }
static napi_value Sum(napi_env env, napi_callback_info info) { napi_value a[1]; if (args(env, info, a, 1) < 1) return err(env, "sum(x)"); EVec* x = arg(env, a[0]); if (!x) return err(env, "sum expects an encrypted vector"); return wrap(env, bgv_sum(G, x)); }
static napi_value Decrypt(napi_env env, napi_callback_info info) {
    napi_value a[1]; if (args(env, info, a, 1) < 1) return err(env, "decrypt(x)"); EVec* x = arg(env, a[0]); if (!x) return err(env, "decrypt expects an encrypted vector");
    if (!G) return err(env, "call init first");
    size_t n = bgv_len(x); napi_value ab, out; void* data = nullptr;
    if (napi_create_arraybuffer(env, n * 4, &data, &ab) != napi_ok || napi_create_typedarray(env, napi_int32_array, n, ab, 0, &out) != napi_ok) return err(env, "allocation failed");
    if (!bgv_decrypt(G, x, static_cast<int32_t*>(data))) return err(env, "cannot decrypt (encrypted under a different key, degree too high, or malformed)"); return out;
}
static napi_value DecryptTotal(napi_env env, napi_callback_info info) {
    napi_value a[1]; if (args(env, info, a, 1) < 1) return err(env, "decryptTotal(x)"); EVec* x = arg(env, a[0]); if (!x) return err(env, "decryptTotal expects an encrypted vector");
    if (!G) return err(env, "call init first");
    bool ok = false; int64_t t = bgv_decrypt_total(G, x, &ok); if (!ok) return err(env, "cannot decrypt (encrypted under a different key, degree too high, or malformed)");
    napi_value r; napi_create_int64(env, t, &r); return r;
}

// ---------------- leveled BGV bindings ----------------
static const napi_type_tag LCTX_TAG = {0x6c62677663747821ULL, 0x0a1b2c3d4e5f6071ULL};
static const napi_type_tag LCT_TAG = {0x6c62677663742121ULL, 0x1a2b3c4d5e6f7081ULL};
static const napi_type_tag EVK_TAG = {0x6c6267766576216bULL, 0x2a3b4c5d6e7f8091ULL};
static const size_t LN = 16384;
static void finLCtx(node_api_basic_env, void* d, void*) { lbgv_free_ctx(static_cast<LCtx*>(d)); }
static void finEvk(node_api_basic_env env, void* d, void* hint) { int64_t a; napi_adjust_external_memory(env, -static_cast<int64_t>(reinterpret_cast<size_t>(hint)), &a); lbgv_free_evk(static_cast<Evk*>(d)); }
static void finLCt(node_api_basic_env env, void* d, void* hint) { int64_t a; napi_adjust_external_memory(env, -static_cast<int64_t>(reinterpret_cast<size_t>(hint)), &a); lbgv_free(static_cast<LCt*>(d)); }
template <typename T> static napi_value wrapT(napi_env env, T* v, const napi_type_tag* tag, node_api_basic_finalize f, size_t bytes, const char* what) {
    if (!v) return err(env, what); napi_value r;
    if (napi_create_external(env, v, f, reinterpret_cast<void*>(bytes), &r) != napi_ok) return err(env, "external");
    if (bytes) { int64_t a; napi_adjust_external_memory(env, static_cast<int64_t>(bytes), &a); }
    if (napi_type_tag_object(env, r, tag) != napi_ok) return err(env, "tag"); return r; }
template <typename T> static T* argT(napi_env env, napi_value x, const napi_type_tag* tag) {
    bool ok = false; if (napi_check_object_type_tag(env, x, tag, &ok) != napi_ok || !ok) return nullptr;
    void* d = nullptr; if (napi_get_value_external(env, x, &d) != napi_ok) return nullptr; return static_cast<T*>(d); }
static napi_value wrapLCt(napi_env env, LCt* v) { return wrapT(env, v, &LCT_TAG, finLCt, v ? size_t(lbgv_parts(v)) * lbgv_level(v) * LN * 4 : 0, "leveled operation rejected (levels exhausted, mismatched operands, or bad input)"); }
static bool bytesArg(napi_env env, napi_value v, void** d, size_t* n) {
    bool isbuf = false; napi_is_buffer(env, v, &isbuf); if (isbuf) return napi_get_buffer_info(env, v, d, n) == napi_ok;
    napi_typedarray_type t; napi_value ab; size_t off; return napi_get_typedarray_info(env, v, &t, n, d, &ab, &off) == napi_ok && t == napi_uint8_array; }
static napi_value bufOut(napi_env env, uint8_t* p, size_t n, bool wipe) {
    if (!p) return err(env, "failed"); napi_value b; void* d; napi_status st = napi_create_buffer_copy(env, n, p, &d, &b);
    if (wipe) for (size_t i = 0; i < n; i++) reinterpret_cast<volatile uint8_t*>(p)[i] = 0;
    bgv_free_bytes(p, n); if (st != napi_ok) return err(env, "buffer"); return b; }
// lContext(levels) -> client context (fresh secret); lContext(levels, true) -> keyless server context; lContext(keyBytes) -> client from key
static napi_value LContext(napi_env env, napi_callback_info info) {
    napi_value a[3]; size_t argc = args(env, info, a, 3); if (argc < 1) return err(env, "lContext(levels | key[, public, t])");
    void* d; size_t n; if (bytesArg(env, a[0], &d, &n)) return wrapT(env, lbgv_new_from_key(static_cast<uint8_t*>(d), n), &LCTX_TAG, finLCtx, 0, "invalid leveled key");
    uint32_t lv = 0; if (napi_get_value_uint32(env, a[0], &lv) != napi_ok) return err(env, "levels must be an integer");
    bool pub = false; if (argc >= 2) napi_get_value_bool(env, a[1], &pub);
    uint32_t t = 65537; if (argc >= 3 && napi_get_value_uint32(env, a[2], &t) != napi_ok) return err(env, "t must be an integer");
    return wrapT(env, t == 65537 ? (pub ? lbgv_new_public(lv) : lbgv_new(lv)) : lbgv_new_t(lv, t, pub), &LCTX_TAG, finLCtx, 0, "levels must be in [2, 13] and t a prime = 1 mod 32768 below 2^20"); }
static LCtx* lctx(napi_env env, napi_value v) { return argT<LCtx>(env, v, &LCTX_TAG); }
// Async variants (lXxxAsync -> Promise): the Rust call runs on the libuv pool (UV_THREADPOOL_SIZE threads), so
// independent operations of a plan run concurrently. Every JS wrapper the call reads is referenced until it ends.
// Portability: Rust's std refers (weakly) to two glibc 2.39 functions for process spawning, which this library never
// does. Hidden local definitions keep the addon loadable on older glibc (e.g. Amazon Linux 2023, glibc 2.34);
// they report "not supported", as an older glibc would.
#include <cerrno>
extern "C" __attribute__((visibility("hidden"))) int pidfd_spawnp(int*, const char*, const void*, const void*, char* const*, char* const*) { return ENOSYS; }
extern "C" __attribute__((visibility("hidden"))) int pidfd_getpid(int) { errno = ENOSYS; return -1; }
struct Job { napi_async_work work; napi_deferred def; std::function<LCt*()> fn; LCt* res = nullptr; std::vector<napi_ref> refs;
    std::function<bool(std::vector<LCt*>&)> fnv; std::vector<LCt*> resv; bool multi = false, ok = false; };
extern "C" void lbgv_job(bool);
static void jobExec(napi_env, void* d) { auto* j = static_cast<Job*>(d); lbgv_job(true); if (j->multi) j->ok = j->fnv(j->resv); else j->res = j->fn(); lbgv_job(false); }
static void jobDone(napi_env env, napi_status, void* d) { auto* j = static_cast<Job*>(d);
    for (auto r : j->refs) napi_delete_reference(env, r);
    if (j->multi) { napi_value arr; napi_create_array_with_length(env, j->resv.size(), &arr); bool good = j->ok;
        for (size_t i = 0; i < j->resv.size(); i++) { LCt* x = j->resv[i]; if (!x) { good = false; continue; } if (!good) { lbgv_free(x); continue; }
            napi_value v; size_t sz = size_t(lbgv_parts(x)) * lbgv_level(x) * LN * 4;
            if (napi_create_external(env, x, finLCt, reinterpret_cast<void*>(sz), &v) != napi_ok) { lbgv_free(x); good = false; continue; }
            int64_t a; napi_adjust_external_memory(env, int64_t(sz), &a); napi_type_tag_object(env, v, &LCT_TAG); napi_set_element(env, arr, i, v); }
        if (good) napi_resolve_deferred(env, j->def, arr);
        else { napi_value m, e; napi_create_string_utf8(env, "leveled operation rejected (bad input)", NAPI_AUTO_LENGTH, &m); napi_create_error(env, nullptr, m, &e); napi_reject_deferred(env, j->def, e); }
        napi_delete_async_work(env, j->work); delete j; return; }
    if (j->res) { napi_value v; if (napi_create_external(env, j->res, finLCt, reinterpret_cast<void*>(size_t(lbgv_parts(j->res)) * lbgv_level(j->res) * LN * 4), &v) == napi_ok) {
            int64_t a; napi_adjust_external_memory(env, int64_t(size_t(lbgv_parts(j->res)) * lbgv_level(j->res) * LN * 4), &a); napi_type_tag_object(env, v, &LCT_TAG); napi_resolve_deferred(env, j->def, v); }
        else { lbgv_free(j->res); napi_value m, e; napi_create_string_utf8(env, "external", NAPI_AUTO_LENGTH, &m); napi_create_error(env, nullptr, m, &e); napi_reject_deferred(env, j->def, e); } }
    else { napi_value m, e; napi_create_string_utf8(env, "leveled operation rejected (levels exhausted, mismatched operands, or bad input)", NAPI_AUTO_LENGTH, &m); napi_create_error(env, nullptr, m, &e); napi_reject_deferred(env, j->def, e); }
    napi_delete_async_work(env, j->work); delete j; }
template <bool A> static napi_value finish(napi_env env, const std::vector<napi_value>& keep, std::function<LCt*()> fn) {
    if (!A) return wrapLCt(env, fn());
    auto* j = new Job(); j->fn = std::move(fn);
    for (auto v : keep) { napi_ref r; if (napi_create_reference(env, v, 1, &r) == napi_ok) j->refs.push_back(r); }
    napi_value promise, name; napi_create_promise(env, &j->def, &promise); napi_create_string_utf8(env, "fhe31", NAPI_AUTO_LENGTH, &name);
    napi_create_async_work(env, nullptr, name, jobExec, jobDone, j, &j->work); napi_queue_async_work(env, j->work); return promise; }
static LCt* lct(napi_env env, napi_value v) { return argT<LCt>(env, v, &LCT_TAG); }
static napi_value LExportKey(napi_env env, napi_callback_info info) { napi_value a[1]; args(env, info, a, 1); LCtx* c = lctx(env, a[0]); if (!c) return err(env, "expected a leveled context"); size_t n = 0; uint8_t* p = lbgv_export_key(c, &n); return bufOut(env, p, n, true); }
static napi_value LEvk(napi_env env, napi_callback_info info) { napi_value a[1]; args(env, info, a, 1); LCtx* c = lctx(env, a[0]); if (!c) return err(env, "expected a leveled context"); size_t n = 0; uint8_t* p = lbgv_evk(c, &n); return bufOut(env, p, n, false); }
static napi_value LLoadEvk(napi_env env, napi_callback_info info) {
    napi_value a[2]; if (args(env, info, a, 2) < 2) return err(env, "lLoadEvk(ctx, bytes)"); LCtx* c = lctx(env, a[0]); void* d; size_t n;
    if (!c || !bytesArg(env, a[1], &d, &n)) return err(env, "lLoadEvk(ctx, Buffer)"); return wrapT(env, lbgv_load_evk(c, static_cast<uint8_t*>(d), n), &EVK_TAG, finEvk, n, "invalid evaluation key (or for other parameters)"); }
static napi_value LEncrypt(napi_env env, napi_callback_info info) {
    napi_value a[2]; if (args(env, info, a, 2) < 2) return err(env, "lEncrypt(ctx, Int32Array)"); LCtx* c = lctx(env, a[0]);
    napi_typedarray_type t; size_t n; void* d; napi_value ab; size_t off;
    if (!c || napi_get_typedarray_info(env, a[1], &t, &n, &d, &ab, &off) != napi_ok || t != napi_int32_array || n > LN) return err(env, "lEncrypt(ctx, Int32Array of at most 16384)");
    return wrapLCt(env, lbgv_encrypt(c, static_cast<int32_t*>(d), n)); }
// lEncryptBytesAsync(ctx, Int32Array) -> Promise<Buffer>: encrypt + serialize on the libuv pool (client side)
struct BJob { napi_async_work work; napi_deferred def; const LCtx* c; const int32_t* d; size_t n; uint8_t* out = nullptr; size_t len = 0; std::vector<napi_ref> refs; };
static napi_value LEncryptBytesAsync(napi_env env, napi_callback_info info) {
    napi_value a[2]; if (args(env, info, a, 2) < 2) return err(env, "lEncryptBytesAsync(ctx, Int32Array)"); LCtx* c = lctx(env, a[0]);
    napi_typedarray_type t; size_t n; void* d; napi_value ab; size_t off;
    if (!c || napi_get_typedarray_info(env, a[1], &t, &n, &d, &ab, &off) != napi_ok || t != napi_int32_array || n > LN) return err(env, "lEncryptBytesAsync(ctx, Int32Array of at most 16384)");
    auto* j = new BJob(); j->c = c; j->d = static_cast<int32_t*>(d); j->n = n;
    for (auto v : {a[0], a[1]}) { napi_ref r; if (napi_create_reference(env, v, 1, &r) == napi_ok) j->refs.push_back(r); }
    napi_value promise, name; napi_create_promise(env, &j->def, &promise); napi_create_string_utf8(env, "fhe31enc", NAPI_AUTO_LENGTH, &name);
    napi_create_async_work(env, nullptr, name, [](napi_env, void* p) { auto* j = static_cast<BJob*>(p); j->out = lbgv_encrypt_bytes(j->c, j->d, j->n, &j->len); },
        [](napi_env env, napi_status, void* p) { auto* j = static_cast<BJob*>(p); for (auto r : j->refs) napi_delete_reference(env, r);
            napi_value b; void* dd; if (j->out && napi_create_buffer_copy(env, j->len, j->out, &dd, &b) == napi_ok) napi_resolve_deferred(env, j->def, b);
            else { napi_value m, e; napi_create_string_utf8(env, "encryption failed", NAPI_AUTO_LENGTH, &m); napi_create_error(env, nullptr, m, &e); napi_reject_deferred(env, j->def, e); }
            if (j->out) bgv_free_bytes(j->out, j->len); napi_delete_async_work(env, j->work); delete j; }, j, &j->work);
    napi_queue_async_work(env, j->work); return promise; }
static napi_value LDecrypt(napi_env env, napi_callback_info info) {
    napi_value a[3]; if (args(env, info, a, 3) < 3) return err(env, "lDecrypt(ctx, ct, length)"); LCtx* c = lctx(env, a[0]); LCt* x = lct(env, a[1]); uint32_t n = 0;
    if (!c || !x || napi_get_value_uint32(env, a[2], &n) != napi_ok || n > LN) return err(env, "lDecrypt(ctx, ct, length <= 16384)");
    napi_value ab, out; void* d; if (napi_create_arraybuffer(env, size_t(n) * 4, &d, &ab) != napi_ok) return err(env, "alloc");
    if (!lbgv_decrypt(c, x, static_cast<int32_t*>(d), n)) return err(env, "cannot decrypt (keyless context or malformed)");
    napi_create_typedarray(env, napi_int32_array, n, ab, 0, &out); return out; }
// lMulRaw(ctx, x, y): product without relinearization (3 parts) for results the key holder decrypts
template <bool A> static napi_value LMulRawT(napi_env env, napi_callback_info info) {
    napi_value a[3]; if (args(env, info, a, 3) < 3) return err(env, "lMulRaw(ctx, x, y)"); LCtx* c = lctx(env, a[0]); LCt *x = lct(env, a[1]), *y = lct(env, a[2]);
    if (!c || !x || !y) return err(env, "lMulRaw(ctx, x, y)"); return finish<A>(env, {a[0], a[1], a[2]}, [=] { return lbgv_mul_raw(c, x, y); }); }
template <bool A> static napi_value LMulT(napi_env env, napi_callback_info info) {
    napi_value a[4]; if (args(env, info, a, 4) < 4) return err(env, "lMul(ctx, x, y, evk)"); LCtx* c = lctx(env, a[0]); LCt *x = lct(env, a[1]), *y = lct(env, a[2]); Evk* e = argT<Evk>(env, a[3], &EVK_TAG);
    if (!c || !x || !y || !e) return err(env, "lMul(ctx, x, y, evk)"); return finish<A>(env, {a[0], a[1], a[2], a[3]}, [=] { return lbgv_mul(c, x, y, e); }); }
// lDot(ctx, [x...], [y...], evk): sum x_i y_i with a single relinearization
template <bool A> static napi_value LDotT(napi_env env, napi_callback_info info) {
    napi_value a[4]; if (args(env, info, a, 4) < 4) return err(env, "lDot(ctx, xs, ys, evk)"); LCtx* c = lctx(env, a[0]); Evk* e = argT<Evk>(env, a[3], &EVK_TAG);
    bool ax = false, ay = false; napi_is_array(env, a[1], &ax); napi_is_array(env, a[2], &ay); uint32_t nx = 0, ny = 0;
    if (!c || !e || !ax || !ay || napi_get_array_length(env, a[1], &nx) != napi_ok || napi_get_array_length(env, a[2], &ny) != napi_ok || nx != ny || nx == 0 || nx > (1u << 20)) return err(env, "lDot(ctx, xs, ys, evk): equal-length non-empty arrays");
    std::vector<const LCt*> px(nx), py(nx); std::vector<napi_value> keep{a[0], a[3]};
    for (uint32_t i = 0; i < nx; i++) { napi_value v, w; napi_get_element(env, a[1], i, &v); px[i] = lct(env, v); napi_get_element(env, a[2], i, &w); py[i] = lct(env, w);
        if (!px[i] || !py[i]) return err(env, "lDot: every element must be a leveled ciphertext"); if (A) { keep.push_back(v); keep.push_back(w); } }
    return finish<A>(env, keep, [=] { return lbgv_dot(c, px.data(), py.data(), nx, e); }); }
static const napi_type_tag LPL_TAG = {0x6c626776706c6e21ULL, 0x3a4b5c6d7e8f90a1ULL};
static void finLPl(node_api_basic_env env, void* d, void* hint) { int64_t a; napi_adjust_external_memory(env, -static_cast<int64_t>(reinterpret_cast<size_t>(hint)), &a); lbgv_free_plain(static_cast<LPlain*>(d)); }
static bool i32Arg(napi_env env, napi_value v, int32_t** d, size_t* n) { napi_typedarray_type t; napi_value ab; size_t off; void* p;
    if (napi_get_typedarray_info(env, v, &t, n, &p, &ab, &off) != napi_ok || t != napi_int32_array || *n > LN) return false; *d = static_cast<int32_t*>(p); return true; }
static napi_value LEncodePlain(napi_env env, napi_callback_info info) {
    napi_value a[2]; if (args(env, info, a, 2) < 2) return err(env, "lEncodePlain(ctx, Int32Array)"); LCtx* c = lctx(env, a[0]); int32_t* d; size_t n;
    if (!c || !i32Arg(env, a[1], &d, &n)) return err(env, "lEncodePlain(ctx, Int32Array of at most 16384)"); LPlain* p = lbgv_encode_plain(c, d, n);
    return wrapT(env, p, &LPL_TAG, finLPl, p ? lbgv_plain_bytes(p) : 0, "encode failed"); }
static napi_value LMulPlain(napi_env env, napi_callback_info info) {
    napi_value a[3]; if (args(env, info, a, 3) < 3) return err(env, "lMulPlain(ctx, x, plain)"); LCtx* c = lctx(env, a[0]); LCt* x = lct(env, a[1]); LPlain* p = argT<LPlain>(env, a[2], &LPL_TAG);
    if (!c || !x || !p) return err(env, "lMulPlain(ctx, x, plain from lEncodePlain)"); return wrapLCt(env, lbgv_mul_plain(c, x, p)); }
static napi_value LAddPlain(napi_env env, napi_callback_info info) {
    napi_value a[3]; if (args(env, info, a, 3) < 3) return err(env, "lAddPlain(ctx, x, Int32Array)"); LCtx* c = lctx(env, a[0]); LCt* x = lct(env, a[1]); int32_t* d; size_t n;
    if (!c || !x || !i32Arg(env, a[2], &d, &n)) return err(env, "lAddPlain(ctx, x, Int32Array of at most 16384)"); return wrapLCt(env, lbgv_add_plain(c, x, d, n)); }
// lShiftOneHot(ctx, parts, Int32Array s) -> [B ciphertexts] (Async: Promise of the array). See LCtx::shift_onehot.
template <bool A> static napi_value LShiftT(napi_env env, napi_callback_info info) {
    napi_value a[3]; if (args(env, info, a, 3) < 3) return err(env, "lShiftOneHot(ctx, parts, s)"); LCtx* c = lctx(env, a[0]); bool ax = false; napi_is_array(env, a[1], &ax);
    uint32_t nx = 0; int32_t* sd; size_t sn; if (!c || !ax || napi_get_array_length(env, a[1], &nx) != napi_ok || nx == 0 || nx > 256 || !i32Arg(env, a[2], &sd, &sn)) return err(env, "lShiftOneHot(ctx, parts, Int32Array)");
    std::vector<const LCt*> px(nx); std::vector<napi_value> keep{a[0], a[2]};
    for (uint32_t i = 0; i < nx; i++) { napi_value v; napi_get_element(env, a[1], i, &v); px[i] = lct(env, v); if (!px[i]) return err(env, "lShiftOneHot: parts must be leveled ciphertexts"); keep.push_back(v); }
    auto run = [=](std::vector<LCt*>& out) { out.assign(nx, nullptr); return lbgv_shift_onehot(c, px.data(), nx, sd, sn, out.data()); };
    if (!A) { std::vector<LCt*> out; if (!run(out)) return err(env, "lShiftOneHot rejected (bad input)"); napi_value arr; napi_create_array_with_length(env, nx, &arr);
        for (uint32_t i = 0; i < nx; i++) napi_set_element(env, arr, i, wrapLCt(env, out[i])); return arr; }
    auto* j = new Job(); j->multi = true; j->fnv = run;
    for (auto v : keep) { napi_ref r; if (napi_create_reference(env, v, 1, &r) == napi_ok) j->refs.push_back(r); }
    napi_value promise, name; napi_create_promise(env, &j->def, &promise); napi_create_string_utf8(env, "fhe31", NAPI_AUTO_LENGTH, &name);
    napi_create_async_work(env, nullptr, name, jobExec, jobDone, j, &j->work); napi_queue_async_work(env, j->work); return promise; }
// lMatrix(ctx, xs, Int32Array W (k x d, row-major), k) -> [k ciphertexts]: out[r] = sum_i W[r][i] xs[i] (small integers)
template <bool A> static napi_value LMatT(napi_env env, napi_callback_info info) {
    napi_value a[4]; if (args(env, info, a, 4) < 4) return err(env, "lMatrix(ctx, xs, W, k)"); LCtx* c = lctx(env, a[0]); bool ax = false; napi_is_array(env, a[1], &ax);
    uint32_t nx = 0, k = 0; int32_t* wd; size_t wn; if (!c || !ax || napi_get_array_length(env, a[1], &nx) != napi_ok || nx == 0 || !i32Arg(env, a[2], &wd, &wn) || napi_get_value_uint32(env, a[3], &k) != napi_ok || k == 0 || wn != size_t(k) * nx) return err(env, "lMatrix(ctx, xs, Int32Array of k * xs.length, k)");
    std::vector<const LCt*> px(nx); std::vector<napi_value> keep{a[0], a[2]};
    for (uint32_t i = 0; i < nx; i++) { napi_value v; napi_get_element(env, a[1], i, &v); px[i] = lct(env, v); if (!px[i]) return err(env, "lMatrix: xs must be leveled ciphertexts"); keep.push_back(v); }
    auto run = [=](std::vector<LCt*>& out) { out.assign(k, nullptr); return lbgv_mat_small(c, px.data(), nx, wd, k, out.data()); };
    if (!A) { std::vector<LCt*> out; if (!run(out)) return err(env, "lMatrix rejected (mixed levels or factors, or weights too large)"); napi_value arr; napi_create_array_with_length(env, k, &arr);
        for (uint32_t i = 0; i < k; i++) napi_set_element(env, arr, i, wrapLCt(env, out[i])); return arr; }
    auto* j = new Job(); j->multi = true; j->fnv = run;
    for (auto v : keep) { napi_ref r; if (napi_create_reference(env, v, 1, &r) == napi_ok) j->refs.push_back(r); }
    napi_value promise, name; napi_create_promise(env, &j->def, &promise); napi_create_string_utf8(env, "fhe31", NAPI_AUTO_LENGTH, &name);
    napi_create_async_work(env, nullptr, name, jobExec, jobDone, j, &j->work); napi_queue_async_work(env, j->work); return promise; }
template <bool A> static napi_value LDotPlainT(napi_env env, napi_callback_info info) {
    napi_value a[3]; if (args(env, info, a, 3) < 3) return err(env, "lDotPlain(ctx, xs, plains)"); LCtx* c = lctx(env, a[0]);
    bool ax = false, ay = false; napi_is_array(env, a[1], &ax); napi_is_array(env, a[2], &ay); uint32_t nx = 0, ny = 0;
    if (!c || !ax || !ay || napi_get_array_length(env, a[1], &nx) != napi_ok || napi_get_array_length(env, a[2], &ny) != napi_ok || nx != ny || nx == 0 || nx > (1u << 20)) return err(env, "lDotPlain(ctx, xs, plains): equal-length non-empty arrays");
    std::vector<const LCt*> px(nx); std::vector<const LPlain*> pp(nx); std::vector<napi_value> keep{a[0]};
    for (uint32_t i = 0; i < nx; i++) { napi_value v, w; napi_get_element(env, a[1], i, &v); px[i] = lct(env, v); napi_get_element(env, a[2], i, &w); pp[i] = argT<LPlain>(env, w, &LPL_TAG);
        if (!px[i] || !pp[i]) return err(env, "lDotPlain: elements must be leveled ciphertexts / encoded plaintexts"); if (A) { keep.push_back(v); keep.push_back(w); } }
    return finish<A>(env, keep, [=] { return lbgv_dot_plain(c, px.data(), pp.data(), nx); }); }
static const napi_type_tag GK_TAG = {0x6c62677667616c21ULL, 0x4a5b6c7d8e9fa0b1ULL};
static void finGk(node_api_basic_env env, void* d, void* hint) { int64_t a; napi_adjust_external_memory(env, -static_cast<int64_t>(reinterpret_cast<size_t>(hint)), &a); lbgv_free_galois(static_cast<GKeys*>(d)); }
static napi_value LGaloisKeys(napi_env env, napi_callback_info info) { napi_value a[1]; args(env, info, a, 1); LCtx* c = lctx(env, a[0]); if (!c) return err(env, "expected a leveled context"); size_t n = 0; uint8_t* p = lbgv_galois_keys(c, &n); return bufOut(env, p, n, false); }
static napi_value LLoadGalois(napi_env env, napi_callback_info info) {
    napi_value a[2]; if (args(env, info, a, 2) < 2) return err(env, "lLoadGaloisKeys(ctx, bytes)"); LCtx* c = lctx(env, a[0]); void* d; size_t n;
    if (!c || !bytesArg(env, a[1], &d, &n)) return err(env, "lLoadGaloisKeys(ctx, Buffer)"); return wrapT(env, lbgv_load_galois(c, static_cast<uint8_t*>(d), n), &GK_TAG, finGk, n, "invalid Galois keys (or for other parameters)"); }
// lSlotOrbit(ctx) -> Uint32Array(N/2): slot indices in rotation order (X -> X^(3^k) moves o[m + k] to o[m])
static napi_value LSlotOrbit(napi_env env, napi_callback_info info) { napi_value a[1]; args(env, info, a, 1); LCtx* c = lctx(env, a[0]); if (!c) return err(env, "lSlotOrbit(ctx)");
    void* d; napi_value ab, out; napi_create_arraybuffer(env, (LN / 2) * 4, &d, &ab); if (!lbgv_slot_orbit(c, static_cast<uint32_t*>(d))) return err(env, "lSlotOrbit failed");
    napi_create_typedarray(env, napi_uint32_array, LN / 2, ab, 0, &out); return out; }
// lGaloisKeysFor(ctx, Uint32Array of Galois elements) -> Buffer (load with lLoadGaloisKeys)
static napi_value LGaloisKeysFor(napi_env env, napi_callback_info info) { napi_value a[2]; if (args(env, info, a, 2) < 2) return err(env, "lGaloisKeysFor(ctx, Uint32Array)"); LCtx* c = lctx(env, a[0]);
    napi_typedarray_type t; size_t n; void* d; napi_value ab; size_t off; if (!c || napi_get_typedarray_info(env, a[1], &t, &n, &d, &ab, &off) != napi_ok || t != napi_uint32_array || n == 0 || n > 256) return err(env, "lGaloisKeysFor(ctx, Uint32Array of 1..256 elements)");
    size_t len = 0; uint8_t* p = lbgv_galois_keys_for(c, static_cast<const uint32_t*>(d), n, &len); if (!p) return err(env, "lGaloisKeysFor: elements must be distinct odd values in (1, 2N)"); return bufOut(env, p, len, false); }
// lRotate(ctx, x, galoisKeys, g): x(X) -> x(X^g), key-switched back (no level used)
template <bool A> static napi_value LRotateT(napi_env env, napi_callback_info info) {
    napi_value a[4]; if (args(env, info, a, 4) < 4) return err(env, "lRotate(ctx, x, galoisKeys, g)"); LCtx* c = lctx(env, a[0]); LCt* x = lct(env, a[1]); GKeys* g = argT<GKeys>(env, a[2], &GK_TAG); uint32_t ge = 0;
    if (!c || !x || !g || napi_get_value_uint32(env, a[3], &ge) != napi_ok) return err(env, "lRotate(ctx, x, galoisKeys, g)"); return finish<A>(env, {a[0], a[1], a[2]}, [=] { return lbgv_rotate(c, x, g, ge); }); }
// lRotateHoisted(ctx, x, galoisKeys, Uint32Array gs, switch) -> [ciphertexts]: one decomposition shared by all rotations
template <bool A> static napi_value LRotHT(napi_env env, napi_callback_info info) {
    napi_value a[5]; if (args(env, info, a, 5) < 5) return err(env, "lRotateHoisted(ctx, x, galoisKeys, Uint32Array, switch)"); LCtx* c = lctx(env, a[0]); LCt* x = lct(env, a[1]); GKeys* g = argT<GKeys>(env, a[2], &GK_TAG);
    napi_typedarray_type t; size_t n; void* d; napi_value ab; size_t off; bool sw = false;
    if (!c || !x || !g || napi_get_typedarray_info(env, a[3], &t, &n, &d, &ab, &off) != napi_ok || t != napi_uint32_array || n == 0 || n > 256 || napi_get_value_bool(env, a[4], &sw) != napi_ok) return err(env, "lRotateHoisted(ctx, x, galoisKeys, Uint32Array of 1..256, switch)");
    const uint32_t* gs = static_cast<const uint32_t*>(d);
    auto run = [=](std::vector<LCt*>& out) { out.assign(n, nullptr); return lbgv_rotate_hoisted(c, x, g, gs, n, sw, out.data()); };
    if (!A) { std::vector<LCt*> out; if (!run(out)) return err(env, "lRotateHoisted rejected (missing key or levels exhausted)"); napi_value arr; napi_create_array_with_length(env, n, &arr);
        for (size_t i = 0; i < n; i++) napi_set_element(env, arr, i, wrapLCt(env, out[i])); return arr; }
    auto* j = new Job(); j->multi = true; j->fnv = run;
    for (auto v : {a[0], a[1], a[2], a[3]}) { napi_ref r; if (napi_create_reference(env, v, 1, &r) == napi_ok) j->refs.push_back(r); }
    napi_value promise, name; napi_create_promise(env, &j->def, &promise); napi_create_string_utf8(env, "fhe31", NAPI_AUTO_LENGTH, &name);
    napi_create_async_work(env, nullptr, name, jobExec, jobDone, j, &j->work); napi_queue_async_work(env, j->work); return promise; }
template <bool A> static napi_value LSumSlotsT(napi_env env, napi_callback_info info) {
    napi_value a[3]; if (args(env, info, a, 3) < 3) return err(env, "lSumSlots(ctx, x, galoisKeys)"); LCtx* c = lctx(env, a[0]); LCt* x = lct(env, a[1]); GKeys* g = argT<GKeys>(env, a[2], &GK_TAG);
    if (!c || !x || !g) return err(env, "lSumSlots(ctx, x, galoisKeys)"); return finish<A>(env, {a[0], a[1], a[2]}, [=] { return lbgv_sum_slots(c, x, g); }); }
static napi_value LPoly(napi_env env, napi_callback_info info) {
    napi_value a[4]; if (args(env, info, a, 4) < 4) return err(env, "lPoly(ctx, x, Int32Array coeffs, evk)"); LCtx* c = lctx(env, a[0]); LCt* x = lct(env, a[1]); Evk* e = argT<Evk>(env, a[3], &EVK_TAG); int32_t* d; size_t n;
    if (!c || !x || !e || !i32Arg(env, a[2], &d, &n)) return err(env, "lPoly(ctx, x, Int32Array coeffs, evk)"); return wrapLCt(env, lbgv_poly(c, x, d, n, e)); }
template <bool A> static napi_value LLutT(napi_env env, napi_callback_info info) {
    napi_value a[5]; if (args(env, info, a, 5) < 5) return err(env, "lLut(ctx, x, lo, Int32Array values, evk)"); LCtx* c = lctx(env, a[0]); LCt* x = lct(env, a[1]); Evk* e = argT<Evk>(env, a[4], &EVK_TAG); int32_t* d; size_t n; int64_t lo;
    if (!c || !x || !e || napi_get_value_int64(env, a[2], &lo) != napi_ok || !i32Arg(env, a[3], &d, &n)) return err(env, "lLut(ctx, x, lo, Int32Array values, evk)");
    std::vector<int32_t> vals(d, d + n); return finish<A>(env, {a[0], a[1], a[4]}, [=] { return lbgv_lut(c, x, lo, vals.data(), vals.size(), e); }); }
static napi_value LMulScalar(napi_env env, napi_callback_info info) {
    napi_value a[3]; if (args(env, info, a, 3) < 3) return err(env, "lMulScalar(ctx, x, k)"); LCtx* c = lctx(env, a[0]); LCt* x = lct(env, a[1]); int64_t k;
    if (!c || !x || napi_get_value_int64(env, a[2], &k) != napi_ok) return err(env, "lMulScalar(ctx, x, integer)"); return wrapLCt(env, lbgv_mul_scalar(c, x, k)); }
static napi_value LSub(napi_env env, napi_callback_info info) {
    napi_value a[3]; if (args(env, info, a, 3) < 3) return err(env, "lSub(ctx, x, y)"); LCtx* c = lctx(env, a[0]); LCt *x = lct(env, a[1]), *y = lct(env, a[2]);
    if (!c || !x || !y) return err(env, "lSub(ctx, x, y)"); return wrapLCt(env, lbgv_sub(c, x, y)); }
static napi_value LModSwitch(napi_env env, napi_callback_info info) {
    napi_value a[2]; if (args(env, info, a, 2) < 2) return err(env, "lModSwitch(ctx, x)"); LCtx* c = lctx(env, a[0]); LCt* x = lct(env, a[1]);
    if (!c || !x) return err(env, "lModSwitch(ctx, x)"); return wrapLCt(env, lbgv_mod_switch(c, x)); }
// lModSwitchKeep(ctx, x, level, once): x at `level` with its message factor unchanged, or (once) as after one plain switch
template <bool A> static napi_value LModSwitchKeepT(napi_env env, napi_callback_info info) {
    napi_value a[4]; uint32_t lv = 0; bool once = false; if (args(env, info, a, 4) < 4) return err(env, "lModSwitchKeep(ctx, x, level, once)"); LCtx* c = lctx(env, a[0]); LCt* x = lct(env, a[1]);
    if (!c || !x || napi_get_value_uint32(env, a[2], &lv) != napi_ok || napi_get_value_bool(env, a[3], &once) != napi_ok) return err(env, "lModSwitchKeep(ctx, x, level, once)");
    return finish<A>(env, {a[0], a[1]}, [=] { return lbgv_mod_switch_keep(c, x, lv, once); }); }
// lLinComb(ctx, [x...], Int32Array ks, c0, switch): c0 + sum k_i x_i
template <bool A> static napi_value LLinCombT(napi_env env, napi_callback_info info) {
    napi_value a[5]; if (args(env, info, a, 5) < 5) return err(env, "lLinComb(ctx, xs, Int32Array ks, c0, switch)"); LCtx* c = lctx(env, a[0]);
    bool ax = false; napi_is_array(env, a[1], &ax); uint32_t nx = 0; int32_t* ks; size_t nk; int64_t c0; bool sw = true;
    if (!c || !ax || napi_get_array_length(env, a[1], &nx) != napi_ok || nx == 0 || nx > (1u << 16) || !i32Arg(env, a[2], &ks, &nk) || nk != nx || napi_get_value_int64(env, a[3], &c0) != napi_ok || napi_get_value_bool(env, a[4], &sw) != napi_ok) return err(env, "lLinComb(ctx, xs, Int32Array ks (same length), c0, switch)");
    std::vector<const LCt*> px(nx); std::vector<napi_value> keep{a[0]};
    for (uint32_t i = 0; i < nx; i++) { napi_value v; napi_get_element(env, a[1], i, &v); px[i] = lct(env, v); if (!px[i]) return err(env, "lLinComb: elements must be leveled ciphertexts"); if (A) keep.push_back(v); }
    std::vector<int32_t> kv(ks, ks + nk); return finish<A>(env, keep, [=] { return lbgv_lin_comb(c, px.data(), kv.data(), nx, c0, sw); }); }
static napi_value LAdd(napi_env env, napi_callback_info info) {
    napi_value a[3]; if (args(env, info, a, 3) < 3) return err(env, "lAdd(ctx, x, y)"); LCtx* c = lctx(env, a[0]); LCt *x = lct(env, a[1]), *y = lct(env, a[2]);
    if (!c || !x || !y) return err(env, "lAdd(ctx, x, y)"); return wrapLCt(env, lbgv_add(c, x, y)); }
// async twins of the cheap ops (they align levels, so they are not free): lAddAsync, lSubAsync, and lScale(ctx, x, k, switch)
template <bool A, bool SUB> static napi_value LAddSubT(napi_env env, napi_callback_info info) {
    napi_value a[3]; if (args(env, info, a, 3) < 3) return err(env, "lAdd/lSub(ctx, x, y)"); LCtx* c = lctx(env, a[0]); LCt *x = lct(env, a[1]), *y = lct(env, a[2]);
    if (!c || !x || !y) return err(env, "lAdd/lSub(ctx, x, y)"); return finish<A>(env, {a[0], a[1], a[2]}, [=] { return SUB ? lbgv_sub(c, x, y) : lbgv_add(c, x, y); }); }
template <bool A> static napi_value LScaleT(napi_env env, napi_callback_info info) {
    napi_value a[4]; if (args(env, info, a, 4) < 4) return err(env, "lScale(ctx, x, k, switch)"); LCtx* c = lctx(env, a[0]); LCt* x = lct(env, a[1]); int64_t k; bool sw = false;
    if (!c || !x || napi_get_value_int64(env, a[2], &k) != napi_ok || napi_get_value_bool(env, a[3], &sw) != napi_ok) return err(env, "lScale(ctx, x, integer, boolean)");
    return finish<A>(env, {a[0], a[1]}, [=]() -> LCt* { LCt* y = lbgv_mul_scalar(c, x, k); if (!y || !sw) return y; LCt* z = lbgv_mod_switch(c, y); lbgv_free(y); return z; }); }
static napi_value LInfo(napi_env env, napi_callback_info info) {
    napi_value a[1]; args(env, info, a, 1); LCt* x = lct(env, a[0]); if (!x) return err(env, "expected a leveled ciphertext");
    napi_value o, v; napi_create_object(env, &o); napi_create_uint32(env, lbgv_level(x), &v); napi_set_named_property(env, o, "level", v);
    napi_create_uint32(env, lbgv_parts(x), &v); napi_set_named_property(env, o, "parts", v); return o; }
static napi_value LSerialize(napi_env env, napi_callback_info info) { napi_value a[1]; args(env, info, a, 1); LCt* x = lct(env, a[0]); if (!x) return err(env, "expected a leveled ciphertext"); size_t n = 0; uint8_t* p = lbgv_serialize(x, &n); return bufOut(env, p, n, false); }
template <bool A> static napi_value LDeserializeT(napi_env env, napi_callback_info info) {
    napi_value a[2]; if (args(env, info, a, 2) < 2) return err(env, "lDeserialize(ctx, bytes)"); LCtx* c = lctx(env, a[0]); void* d; size_t n;
    if (!c || !bytesArg(env, a[1], &d, &n)) return err(env, "lDeserialize(ctx, Buffer)"); uint8_t* p = static_cast<uint8_t*>(d);
    return finish<A>(env, {a[0], a[1]}, [=] { return lbgv_deserialize(c, p, n); }); }
static napi_value Module(napi_env env, napi_value exports) {
    // free (and wipe) this thread's context when the environment (main thread or worker) shuts down
    napi_add_env_cleanup_hook(env, [](void*) { if (G) { bgv_free_ctx(G); G = nullptr; } }, nullptr);
    napi_property_descriptor d[] = {
        {"init", 0, Init, 0, 0, 0, napi_default, 0}, {"encrypt", 0, Encrypt, 0, 0, 0, napi_default, 0}, {"add", 0, Add, 0, 0, 0, napi_default, 0},
        {"dot", 0, Dot, 0, 0, 0, napi_default, 0}, {"sum", 0, Sum, 0, 0, 0, napi_default, 0}, {"decrypt", 0, Decrypt, 0, 0, 0, napi_default, 0},
        {"decryptTotal", 0, DecryptTotal, 0, 0, 0, napi_default, 0}, {"mul", 0, Mul, 0, 0, 0, napi_default, 0},
        {"mulPlain", 0, MulPlain, 0, 0, 0, napi_default, 0}, {"addPlain", 0, AddPlain, 0, 0, 0, napi_default, 0},
        {"mulScalar", 0, MulScalar, 0, 0, 0, napi_default, 0}, {"addScalar", 0, AddScalar, 0, 0, 0, napi_default, 0}, {"affine", 0, Affine, 0, 0, 0, napi_default, 0}, {"mulAny", 0, MulAny, 0, 0, 0, napi_default, 0}, {"encodePlain", 0, EncodePlain, 0, 0, 0, napi_default, 0}, {"exportKey", 0, ExportKey, 0, 0, 0, napi_default, 0}, {"params", 0, Params, 0, 0, 0, napi_default, 0}, {"info", 0, Info, 0, 0, 0, napi_default, 0},
        {"serialize", 0, SerializeT<false>, 0, 0, 0, napi_default, 0}, {"deserialize", 0, DeserializeT<false>, 0, 0, 0, napi_default, 0},
        {"serializeSeeded", 0, SerializeT<true>, 0, 0, 0, napi_default, 0}, {"deserializeSeeded", 0, DeserializeT<true>, 0, 0, 0, napi_default, 0},
        {"lContext", 0, LContext, 0, 0, 0, napi_default, 0}, {"lExportKey", 0, LExportKey, 0, 0, 0, napi_default, 0}, {"lEvk", 0, LEvk, 0, 0, 0, napi_default, 0},
        {"lLoadEvk", 0, LLoadEvk, 0, 0, 0, napi_default, 0}, {"lEncrypt", 0, LEncrypt, 0, 0, 0, napi_default, 0}, {"lEncryptBytesAsync", 0, LEncryptBytesAsync, 0, 0, 0, napi_default, 0}, {"lDecrypt", 0, LDecrypt, 0, 0, 0, napi_default, 0},
        {"lMul", 0, LMulT<false>, 0, 0, 0, napi_default, 0}, {"lMulRaw", 0, LMulRawT<false>, 0, 0, 0, napi_default, 0}, {"lMulRawAsync", 0, LMulRawT<true>, 0, 0, 0, napi_default, 0}, {"lMulAsync", 0, LMulT<true>, 0, 0, 0, napi_default, 0}, {"lDot", 0, LDotT<false>, 0, 0, 0, napi_default, 0}, {"lDotAsync", 0, LDotT<true>, 0, 0, 0, napi_default, 0}, {"lPoly", 0, LPoly, 0, 0, 0, napi_default, 0}, {"lLut", 0, LLutT<false>, 0, 0, 0, napi_default, 0}, {"lLutAsync", 0, LLutT<true>, 0, 0, 0, napi_default, 0}, {"lMulScalar", 0, LMulScalar, 0, 0, 0, napi_default, 0}, {"lSub", 0, LSub, 0, 0, 0, napi_default, 0}, {"lModSwitch", 0, LModSwitch, 0, 0, 0, napi_default, 0}, {"lModSwitchKeep", 0, LModSwitchKeepT<false>, 0, 0, 0, napi_default, 0}, {"lModSwitchKeepAsync", 0, LModSwitchKeepT<true>, 0, 0, 0, napi_default, 0}, {"lLinComb", 0, LLinCombT<false>, 0, 0, 0, napi_default, 0}, {"lLinCombAsync", 0, LLinCombT<true>, 0, 0, 0, napi_default, 0}, {"lGaloisKeys", 0, LGaloisKeys, 0, 0, 0, napi_default, 0}, {"lLoadGaloisKeys", 0, LLoadGalois, 0, 0, 0, napi_default, 0}, {"lSumSlots", 0, LSumSlotsT<false>, 0, 0, 0, napi_default, 0}, {"lSumSlotsAsync", 0, LSumSlotsT<true>, 0, 0, 0, napi_default, 0}, {"lEncodePlain", 0, LEncodePlain, 0, 0, 0, napi_default, 0}, {"lMulPlain", 0, LMulPlain, 0, 0, 0, napi_default, 0}, {"lAddPlain", 0, LAddPlain, 0, 0, 0, napi_default, 0}, {"lRotateHoisted", 0, LRotHT<false>, 0, 0, 0, napi_default, 0}, {"lRotateHoistedAsync", 0, LRotHT<true>, 0, 0, 0, napi_default, 0}, {"lSlotOrbit", 0, LSlotOrbit, 0, 0, 0, napi_default, 0}, {"lGaloisKeysFor", 0, LGaloisKeysFor, 0, 0, 0, napi_default, 0}, {"lRotate", 0, LRotateT<false>, 0, 0, 0, napi_default, 0}, {"lRotateAsync", 0, LRotateT<true>, 0, 0, 0, napi_default, 0}, {"lMatrix", 0, LMatT<false>, 0, 0, 0, napi_default, 0}, {"lMatrixAsync", 0, LMatT<true>, 0, 0, 0, napi_default, 0}, {"lShiftOneHot", 0, LShiftT<false>, 0, 0, 0, napi_default, 0}, {"lShiftOneHotAsync", 0, LShiftT<true>, 0, 0, 0, napi_default, 0}, {"lDotPlain", 0, LDotPlainT<false>, 0, 0, 0, napi_default, 0}, {"lDotPlainAsync", 0, LDotPlainT<true>, 0, 0, 0, napi_default, 0}, {"lAdd", 0, LAdd, 0, 0, 0, napi_default, 0}, {"lAddAsync", 0, LAddSubT<true, false>, 0, 0, 0, napi_default, 0}, {"lSubAsync", 0, LAddSubT<true, true>, 0, 0, 0, napi_default, 0}, {"lScale", 0, LScaleT<false>, 0, 0, 0, napi_default, 0}, {"lScaleAsync", 0, LScaleT<true>, 0, 0, 0, napi_default, 0}, {"lInfo", 0, LInfo, 0, 0, 0, napi_default, 0},
        {"lSerialize", 0, LSerialize, 0, 0, 0, napi_default, 0}, {"lDeserialize", 0, LDeserializeT<false>, 0, 0, 0, napi_default, 0}, {"lDeserializeAsync", 0, LDeserializeT<true>, 0, 0, 0, napi_default, 0}};
    napi_define_properties(env, exports, sizeof(d) / sizeof(d[0]), d); return exports;
}
NAPI_MODULE(fhe31, Module)
