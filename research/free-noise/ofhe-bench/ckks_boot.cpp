// Times CKKS bootstrapping at 128-bit security (OpenFHE defaults), full packing, and the
// per-slot cost of mult+relin and add at the bottom of the chain. Run with OMP_NUM_THREADS=1 and =12.
#include "openfhe.h"
#include <chrono>
using namespace lbcrypto;
static double now() { return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count(); }

int main(int argc, char** argv) {
    uint32_t after = argc > 1 ? std::stoi(argv[1]) : 10;      // levels available after bootstrap
    uint32_t lb = argc > 2 ? std::stoi(argv[2]) : 4;          // level budget per linear transform
    SecretKeyDist dist = (argc > 3 && std::string(argv[3]) == "sparse") ? SPARSE_ENCAPSULATED : UNIFORM_TERNARY;
    CCParams<CryptoContextCKKSRNS> p;
    p.SetSecretKeyDist(dist);
    p.SetSecurityLevel(HEStd_128_classic);
    uint32_t sb = argc > 7 ? std::stoi(argv[7]) : 59; p.SetScalingModSize(sb); p.SetFirstModSize(sb + 1);
    p.SetScalingTechnique(FLEXIBLEAUTO);
    if (argc > 5) p.SetNumLargeDigits(std::stoi(argv[5]));
    std::vector<uint32_t> levelBudget = {lb, lb};
    bool stc = argc > 6 && std::string(argv[6]) == "stc";
    uint32_t depth = stc ? after + lb + FHECKKSRNS::GetBootstrapDepth({lb, 0}, dist)
                         : after + FHECKKSRNS::GetBootstrapDepth(levelBudget, dist);
    p.SetMultiplicativeDepth(depth);
    auto cc = GenCryptoContext(p);
    for (auto f : {PKE, KEYSWITCH, LEVELEDSHE, ADVANCEDSHE, FHE}) cc->Enable(f);
    uint32_t N = cc->GetRingDimension(), slots = argc > 4 ? std::stoi(argv[4]) : N / 2;
    std::cout << "N=" << N << " slots=" << slots << " depth=" << depth << " levelsAfter=" << after
              << " stcFirst=" << stc << " dist=" << (dist == SPARSE_ENCAPSULATED ? "sparse_encap" : "uniform_ternary") << " logQ=" << cc->GetModulus().GetMSB() << std::endl;
    double t0 = now();
    if (stc) cc->EvalBootstrapSetup(levelBudget, {0, 0}, slots, 0, true, true); else cc->EvalBootstrapSetup(levelBudget, {0, 0}, slots);
    std::cout << "setup_done_s=" << now() - t0 << std::endl;
    auto kp = cc->KeyGen();
    cc->EvalMultKeyGen(kp.secretKey);
    std::cout << "multkey_done" << std::endl;
    cc->EvalBootstrapKeyGen(kp.secretKey, slots);
    std::cout << "keygen_s=" << now() - t0 << std::endl;
    std::vector<double> x(slots); for (uint32_t i = 0; i < slots; i++) x[i] = 0.25 + 0.5 * std::sin(i);
    auto pt = cc->MakeCKKSPackedPlaintext(x, 1, stc ? depth - 1 - lb : depth - 1, nullptr, slots);
    auto ct = cc->Encrypt(kp.publicKey, pt);
    auto r = cc->EvalBootstrap(ct); // warm-up
    int reps = 2; t0 = now();
    for (int i = 0; i < reps; i++) r = cc->EvalBootstrap(ct);
    double tb = (now() - t0) / reps;
    Plaintext out; cc->Decrypt(kp.secretKey, r, &out); out->SetLength(8);
    std::cout << "levels_after_boot=" << depth - r->GetLevel() << " precision_bits=" << out->GetLogPrecision() << std::endl;
    std::cout << "bootstrap_s=" << tb << " per_slot_us=" << tb * 1e6 / slots << std::endl;
    // Ops on the freshly bootstrapped ciphertext.
    reps = 20; t0 = now(); Ciphertext<DCRTPoly> m;
    for (int i = 0; i < reps; i++) m = cc->EvalMult(r, r);
    double tm = (now() - t0) / reps;
    t0 = now(); for (int i = 0; i < reps; i++) m = cc->EvalAdd(r, r);
    double ta = (now() - t0) / reps;
    std::cout << "mult_relin_rescale_ms=" << tm * 1e3 << " per_slot_ns=" << tm * 1e9 / slots
              << "  add_ms=" << ta * 1e3 << " per_slot_ns=" << ta * 1e9 / slots << std::endl;
    return 0;
}
