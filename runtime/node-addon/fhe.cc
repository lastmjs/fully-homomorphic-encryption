// Minimal Node.js N-API binding over OpenFHE BGV (128-bit security). Prototype runtime for
// "write a Node app, run it encrypted". Values are integers mod t = 65537 (signed range +-32768).
// An encrypted vector of any length is a list of packed ciphertexts.
#include <node_api.h>
#include "openfhe.h"
#include <memory>
#include <vector>
using namespace lbcrypto;

struct Ctx { CryptoContext<DCRTPoly> cc; KeyPair<DCRTPoly> kp; size_t S = 0; };
static std::unique_ptr<Ctx> G;
struct EVec { std::vector<Ciphertext<DCRTPoly>> cts; size_t len; };

#define CHECK(x) do { if ((x) != napi_ok) { napi_throw_error(env, nullptr, "napi call failed: " #x); return nullptr; } } while (0)

static napi_value err(napi_env env, const char* m) { napi_throw_error(env, nullptr, m); return nullptr; }
static void fin(napi_env, void* d, void*) { delete static_cast<EVec*>(d); }
static napi_value wrap(napi_env env, EVec* v) { napi_value r; if (napi_create_external(env, v, fin, nullptr, &r) != napi_ok) { delete v; return err(env, "external"); } return r; }
static EVec* unwrap(napi_env env, napi_value x) { void* d = nullptr; if (napi_get_value_external(env, x, &d) != napi_ok) return nullptr; return static_cast<EVec*>(d); }

static napi_value Init(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value a[1]; CHECK(napi_get_cb_info(env, info, &argc, a, nullptr, nullptr));
    uint32_t depth = 2; if (argc >= 1) napi_get_value_uint32(env, a[0], &depth);
    try {
        CCParams<CryptoContextBGVRNS> p; p.SetPlaintextModulus(65537); p.SetMultiplicativeDepth(depth); p.SetSecurityLevel(HEStd_128_classic);
        G = std::make_unique<Ctx>(); G->cc = GenCryptoContext(p);
        for (auto f : {PKE, KEYSWITCH, LEVELEDSHE, ADVANCEDSHE}) G->cc->Enable(f);
        G->kp = G->cc->KeyGen(); G->cc->EvalMultKeyGen(G->kp.secretKey); G->cc->EvalSumKeyGen(G->kp.secretKey);
        G->S = G->cc->GetEncodingParams()->GetBatchSize();
    } catch (std::exception& e) { return err(env, e.what()); }
    napi_value o, v1, v2; CHECK(napi_create_object(env, &o));
    CHECK(napi_create_uint32(env, G->cc->GetRingDimension(), &v1)); CHECK(napi_set_named_property(env, o, "ringDim", v1));
    CHECK(napi_create_uint32(env, (uint32_t)G->S, &v2)); CHECK(napi_set_named_property(env, o, "slots", v2));
    return o;
}

static napi_value Encrypt(napi_env env, napi_callback_info info) {
    if (!G) return err(env, "call init first");
    size_t argc = 1; napi_value a[1]; CHECK(napi_get_cb_info(env, info, &argc, a, nullptr, nullptr));
    napi_typedarray_type t; size_t len; void* data; napi_value ab; size_t off;
    if (argc < 1 || napi_get_typedarray_info(env, a[0], &t, &len, &data, &ab, &off) != napi_ok || t != napi_int32_array) return err(env, "encrypt expects an Int32Array");
    auto* in = static_cast<int32_t*>(data); auto* v = new EVec{{}, len};
    try {
        for (size_t s = 0; s < len; s += G->S) {
            std::vector<int64_t> chunk(G->S, 0); for (size_t i = s; i < std::min(len, s + G->S); i++) chunk[i - s] = in[i];
            v->cts.push_back(G->cc->Encrypt(G->kp.publicKey, G->cc->MakePackedPlaintext(chunk)));
        }
    } catch (std::exception& e) { delete v; return err(env, e.what()); }
    return wrap(env, v);
}

template <class F> static napi_value Binary(napi_env env, napi_callback_info info, F f) {
    size_t argc = 2; napi_value a[2]; CHECK(napi_get_cb_info(env, info, &argc, a, nullptr, nullptr));
    EVec* x = argc >= 2 ? unwrap(env, a[0]) : nullptr; EVec* y = argc >= 2 ? unwrap(env, a[1]) : nullptr;
    if (!x || !y || x->cts.size() != y->cts.size()) return err(env, "expects two encrypted vectors of equal length");
    auto* r = new EVec{{}, x->len};
    try { for (size_t c = 0; c < x->cts.size(); c++) r->cts.push_back(f(x->cts[c], y->cts[c])); }
    catch (std::exception& e) { delete r; return err(env, e.what()); }
    return wrap(env, r);
}
static napi_value Add(napi_env env, napi_callback_info info) { return Binary(env, info, [](auto& a, auto& b) { return G->cc->EvalAdd(a, b); }); }
static napi_value Mul(napi_env env, napi_callback_info info) { return Binary(env, info, [](auto& a, auto& b) { return G->cc->EvalMult(a, b); }); }

// dot(x, y): encrypted scalar <x, y>, lazy relinearization (one relin + one slot-sum at the end).
static napi_value Dot(napi_env env, napi_callback_info info) {
    size_t argc = 2; napi_value a[2]; CHECK(napi_get_cb_info(env, info, &argc, a, nullptr, nullptr));
    EVec* x = argc >= 2 ? unwrap(env, a[0]) : nullptr; EVec* y = argc >= 2 ? unwrap(env, a[1]) : nullptr;
    if (!x || !y || x->cts.size() != y->cts.size() || x->cts.empty()) return err(env, "expects two encrypted vectors of equal length");
    auto* r = new EVec{{}, 1};
    try {
        auto acc = G->cc->EvalMultNoRelin(x->cts[0], y->cts[0]);
        for (size_t c = 1; c < x->cts.size(); c++) G->cc->EvalAddInPlace(acc, G->cc->EvalMultNoRelin(x->cts[c], y->cts[c]));
        r->cts.push_back(G->cc->EvalSum(G->cc->Relinearize(acc), G->S));
    } catch (std::exception& e) { delete r; return err(env, e.what()); }
    return wrap(env, r);
}

static napi_value Sum(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value a[1]; CHECK(napi_get_cb_info(env, info, &argc, a, nullptr, nullptr));
    EVec* x = argc >= 1 ? unwrap(env, a[0]) : nullptr; if (!x || x->cts.empty()) return err(env, "expects an encrypted vector");
    auto* r = new EVec{{}, 1};
    try { auto acc = x->cts[0]->Clone(); for (size_t c = 1; c < x->cts.size(); c++) G->cc->EvalAddInPlace(acc, x->cts[c]); r->cts.push_back(G->cc->EvalSum(acc, G->S)); }
    catch (std::exception& e) { delete r; return err(env, e.what()); }
    return wrap(env, r);
}

static napi_value Decrypt(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value a[1]; CHECK(napi_get_cb_info(env, info, &argc, a, nullptr, nullptr));
    EVec* x = argc >= 1 ? unwrap(env, a[0]) : nullptr; if (!x) return err(env, "expects an encrypted vector");
    napi_value ab, out; void* data; CHECK(napi_create_arraybuffer(env, x->len * 4, &data, &ab)); CHECK(napi_create_typedarray(env, napi_int32_array, x->len, ab, 0, &out));
    auto* o = static_cast<int32_t*>(data);
    try {
        for (size_t c = 0; c < x->cts.size(); c++) {
            Plaintext pt; G->cc->Decrypt(G->kp.secretKey, x->cts[c], &pt); pt->SetLength(G->S);
            auto& v = pt->GetPackedValue();
            for (size_t i = 0; i < G->S && c * G->S + i < x->len; i++) o[c * G->S + i] = (int32_t)v[i];
        }
    } catch (std::exception& e) { return err(env, e.what()); }
    return out;
}

static napi_value Module(napi_env env, napi_value exports) {
    napi_property_descriptor d[] = {
        {"init", 0, Init, 0, 0, 0, napi_default, 0}, {"encrypt", 0, Encrypt, 0, 0, 0, napi_default, 0},
        {"add", 0, Add, 0, 0, 0, napi_default, 0}, {"mul", 0, Mul, 0, 0, 0, napi_default, 0},
        {"dot", 0, Dot, 0, 0, 0, napi_default, 0}, {"sum", 0, Sum, 0, 0, 0, napi_default, 0},
        {"decrypt", 0, Decrypt, 0, 0, 0, napi_default, 0}};
    napi_define_properties(env, exports, sizeof(d) / sizeof(d[0]), d);
    return exports;
}
NAPI_MODULE(NODE_GYP_MODULE_NAME, Module)
