// Node.js N-API binding over the bgv31 Rust backend (secret-key RNS-BGV, N = 2^14, t = 65537,
// three 31-bit primes). Same API shape as fhe.cc. sum/dot return a ciphertext whose slots sum to the
// result; decryptTotal() finishes on the key holder's side (no relinearization or rotations needed).
#include <node_api.h>
#include <cstdint>
#include <cstddef>
extern "C" {
struct Ctx; struct EVec;
Ctx* bgv_new(); EVec* bgv_encrypt(Ctx*, const int32_t*, size_t); void bgv_free(EVec*); size_t bgv_len(const EVec*);
EVec* bgv_add(const Ctx*, const EVec*, const EVec*); EVec* bgv_sum(const Ctx*, const EVec*); EVec* bgv_dot(const Ctx*, const EVec*, const EVec*);
void bgv_decrypt(const Ctx*, const EVec*, int32_t*); int64_t bgv_decrypt_total(const Ctx*, const EVec*);
}
static Ctx* G = nullptr;
static napi_value err(napi_env env, const char* m) { napi_throw_error(env, nullptr, m); return nullptr; }
static void fin(napi_env, void* d, void*) { bgv_free(static_cast<EVec*>(d)); }
static napi_value wrap(napi_env env, EVec* v) { if (!v) return err(env, "operation failed (mismatched lengths?)"); napi_value r; if (napi_create_external(env, v, fin, nullptr, &r) != napi_ok) { bgv_free(v); return err(env, "external"); } return r; }
static EVec* arg(napi_env env, napi_value x) { void* d = nullptr; if (napi_get_value_external(env, x, &d) != napi_ok) return nullptr; return static_cast<EVec*>(d); }
static size_t args(napi_env env, napi_callback_info info, napi_value* a, size_t n) { size_t argc = n; napi_get_cb_info(env, info, &argc, a, nullptr, nullptr); return argc; }

static napi_value Init(napi_env env, napi_callback_info) { if (!G) G = bgv_new(); napi_value o, v; napi_create_object(env, &o); napi_create_uint32(env, 16384, &v); napi_set_named_property(env, o, "slots", v); return o; }
static napi_value Encrypt(napi_env env, napi_callback_info info) {
    if (!G) return err(env, "call init first"); napi_value a[1];
    napi_typedarray_type t; size_t len; void* data; napi_value ab; size_t off;
    if (args(env, info, a, 1) < 1 || napi_get_typedarray_info(env, a[0], &t, &len, &data, &ab, &off) != napi_ok || t != napi_int32_array) return err(env, "encrypt expects an Int32Array");
    return wrap(env, bgv_encrypt(G, static_cast<int32_t*>(data), len));
}
static napi_value Add(napi_env env, napi_callback_info info) { napi_value a[2]; if (args(env, info, a, 2) < 2) return err(env, "add(x, y)"); EVec *x = arg(env, a[0]), *y = arg(env, a[1]); if (!x || !y) return err(env, "add expects encrypted vectors"); return wrap(env, bgv_add(G, x, y)); }
static napi_value Dot(napi_env env, napi_callback_info info) { napi_value a[2]; if (args(env, info, a, 2) < 2) return err(env, "dot(x, y)"); EVec *x = arg(env, a[0]), *y = arg(env, a[1]); if (!x || !y) return err(env, "dot expects encrypted vectors"); return wrap(env, bgv_dot(G, x, y)); }
static napi_value Sum(napi_env env, napi_callback_info info) { napi_value a[1]; if (args(env, info, a, 1) < 1) return err(env, "sum(x)"); EVec* x = arg(env, a[0]); if (!x) return err(env, "sum expects an encrypted vector"); return wrap(env, bgv_sum(G, x)); }
static napi_value Decrypt(napi_env env, napi_callback_info info) {
    napi_value a[1]; if (args(env, info, a, 1) < 1) return err(env, "decrypt(x)"); EVec* x = arg(env, a[0]); if (!x) return err(env, "decrypt expects an encrypted vector");
    size_t n = bgv_len(x); napi_value ab, out; void* data; napi_create_arraybuffer(env, n * 4, &data, &ab); napi_create_typedarray(env, napi_int32_array, n, ab, 0, &out);
    bgv_decrypt(G, x, static_cast<int32_t*>(data)); return out;
}
static napi_value DecryptTotal(napi_env env, napi_callback_info info) {
    napi_value a[1]; if (args(env, info, a, 1) < 1) return err(env, "decryptTotal(x)"); EVec* x = arg(env, a[0]); if (!x) return err(env, "decryptTotal expects an encrypted vector");
    napi_value r; napi_create_int64(env, bgv_decrypt_total(G, x), &r); return r;
}
static napi_value Module(napi_env env, napi_value exports) {
    napi_property_descriptor d[] = {
        {"init", 0, Init, 0, 0, 0, napi_default, 0}, {"encrypt", 0, Encrypt, 0, 0, 0, napi_default, 0}, {"add", 0, Add, 0, 0, 0, napi_default, 0},
        {"dot", 0, Dot, 0, 0, 0, napi_default, 0}, {"sum", 0, Sum, 0, 0, 0, napi_default, 0}, {"decrypt", 0, Decrypt, 0, 0, 0, napi_default, 0},
        {"decryptTotal", 0, DecryptTotal, 0, 0, 0, napi_default, 0}};
    napi_define_properties(env, exports, sizeof(d) / sizeof(d[0]), d); return exports;
}
NAPI_MODULE(fhe31, Module)
