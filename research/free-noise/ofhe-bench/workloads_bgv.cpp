// BGV variant of workloads.cpp. End-to-end slowdown vs native, BGV exact integers, 128-bit security.
// Workloads on n = 2^20 64-bit-ish values (plaintext modulus t = 65537, values < t):
//  W1 sum of a vector;  W2 affine map y = 3x + 7 elementwise;  W3 dot product <x, w> with plaintext weights;
//  W4 elementwise product x*y of two encrypted vectors (ct x ct, relin).
#include "openfhe.h"
#include <chrono>
using namespace lbcrypto;
static double now() { return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count(); }
template <class F> double bench(F f, int reps) { f(); double t = now(); for (int i = 0; i < reps; i++) f(); return (now() - t) / reps; }

int main() {
    CCParams<CryptoContextBGVRNS> p;
    p.SetPlaintextModulus(65537);
    p.SetMultiplicativeDepth(2);
    p.SetSecurityLevel(HEStd_128_classic);
    auto cc = GenCryptoContext(p);
    for (auto f : {PKE, KEYSWITCH, LEVELEDSHE, ADVANCEDSHE}) cc->Enable(f);
    auto kp = cc->KeyGen(); cc->EvalMultKeyGen(kp.secretKey); cc->EvalSumKeyGen(kp.secretKey);
    size_t S = cc->GetEncodingParams()->GetBatchSize(), N = cc->GetRingDimension();
    const size_t n = 1 << 20; size_t C = n / S;
    std::cout << "N=" << N << " slots=" << S << " ciphertexts=" << C << " logQ=" << cc->GetModulus().GetMSB() << std::endl;
    std::vector<int64_t> v(S); for (size_t i = 0; i < S; i++) v[i] = (i * 2654435761u) % 1000;
    auto pt = cc->MakePackedPlaintext(v);
    std::vector<Ciphertext<DCRTPoly>> X, Y; for (size_t c = 0; c < C; c++) { X.push_back(cc->Encrypt(kp.publicKey, pt)); Y.push_back(cc->Encrypt(kp.publicKey, pt)); }
    std::vector<int64_t> three(S, 3), seven(S, 7); auto p3 = cc->MakePackedPlaintext(three), p7 = cc->MakePackedPlaintext(seven);
    // Native baselines on n uint64 values.
    std::vector<uint64_t> xs(n), ys(n), out(n); for (size_t i = 0; i < n; i++) { xs[i] = i % 1000; ys[i] = (i * 7) % 1000; }
    volatile uint64_t sink = 0;
    double n1 = bench([&] { uint64_t s = 0; for (auto a : xs) s += a; sink = s; }, 20);
    double n2 = bench([&] { for (size_t i = 0; i < n; i++) out[i] = 3 * xs[i] + 7; sink = out[n / 2]; }, 20);
    double n3 = bench([&] { uint64_t s = 0; for (size_t i = 0; i < n; i++) s += xs[i] * ys[i]; sink = s; }, 20);
    double n4 = bench([&] { for (size_t i = 0; i < n; i++) out[i] = xs[i] * ys[i]; sink = out[n / 2]; }, 20);
    // FHE versions.
    double f1 = bench([&] { auto acc = X[0]; for (size_t c = 1; c < C; c++) acc = cc->EvalAdd(acc, X[c]); auto s = cc->EvalSum(acc, S); }, 2);
    double f2 = bench([&] { for (size_t c = 0; c < C; c++) { auto r = cc->EvalAdd(cc->EvalMult(X[c], p3), p7); } }, 2);
    double f3 = bench([&] { auto acc = cc->EvalMult(X[0], p3); for (size_t c = 1; c < C; c++) acc = cc->EvalAdd(acc, cc->EvalMult(X[c], p3)); auto s = cc->EvalSum(acc, S); }, 2);
    double f4 = bench([&] { for (size_t c = 0; c < C; c++) { auto r = cc->EvalMult(X[c], Y[c]); } }, 1);
    double n5 = n3;
    // W5: encrypted x encrypted dot product, lazy relinearization (tensor only, one relin at the end).
    double f5 = bench([&] { auto acc = cc->EvalMultNoRelin(X[0], Y[0]); for (size_t c = 1; c < C; c++) acc = cc->EvalAdd(acc, cc->EvalMultNoRelin(X[c], Y[c])); acc = cc->Relinearize(acc); auto s = cc->EvalSum(acc, S); }, 1);
    // W6: same with relinearization after every product.
    double f6 = bench([&] { auto acc = cc->EvalMult(X[0], Y[0]); for (size_t c = 1; c < C; c++) acc = cc->EvalAdd(acc, cc->EvalMult(X[c], Y[c])); auto s = cc->EvalSum(acc, S); }, 1);
    auto lazyacc = cc->EvalMultNoRelin(X[0], Y[0]);
    double f7 = bench([&] { auto r = cc->Relinearize(lazyacc); auto s = cc->EvalSum(r, S); }, 3);
    printf("W7 final relin + EvalSum (fixed cost): %.1f ms\n", f7 * 1e3);
    auto row = [](const char* name, double f, double nat) { printf("%-28s fhe=%9.1f ms native=%8.3f ms slowdown=%9.0fx\n", name, f * 1e3, nat * 1e3, f / nat); };
    row("W1 sum", f1, n1); row("W2 affine 3x+7", f2, n2); row("W3 dot with plain weights", f3, n3); row("W4 ct*ct elementwise", f4, n4); row("W5 ct.ct dot, lazy relin", f5, n5); row("W6 ct.ct dot, eager relin", f6, n5);
    return 0;
}
