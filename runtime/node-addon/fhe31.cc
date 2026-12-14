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
        {"serializeSeeded", 0, SerializeT<true>, 0, 0, 0, napi_default, 0}, {"deserializeSeeded", 0, DeserializeT<true>, 0, 0, 0, napi_default, 0}};
    napi_define_properties(env, exports, sizeof(d) / sizeof(d[0]), d); return exports;
}
NAPI_MODULE(fhe31, Module)
