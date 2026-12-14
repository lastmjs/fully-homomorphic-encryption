//! Measures the TFHE-rs v1.9 default bootstrap on this CPU, phase by phase.
//! Run: cargo run --release   (prints a table; see ../cost-model)
use rayon::prelude::*;
use std::time::Instant;
use tfhe::core_crypto::prelude::*;
use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128 as P;

fn time<F: FnMut()>(reps: usize, mut f: F) -> f64 {
    f(); // warm-up
    let t = Instant::now();
    for _ in 0..reps { f(); }
    t.elapsed().as_secs_f64() / reps as f64
}

fn main() {
    let threads = rayon::current_num_threads();
    println!("params: n={} k={} N={} pbs(B=2^{}, l={}) ks(B=2^{}, l={})  threads={}",
        P.lwe_dimension.0, P.glwe_dimension.0, P.polynomial_size.0,
        P.pbs_base_log.0, P.pbs_level.0, P.ks_base_log.0, P.ks_level.0, threads);

    let mut boxed_seeder = new_seeder();
    let seeder = boxed_seeder.as_mut();
    let mut sgen = SecretRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed());
    let mut egen = EncryptionRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed(), seeder);
    let modulus = P.ciphertext_modulus;

    let small_sk = LweSecretKey::generate_new_binary(P.lwe_dimension, &mut sgen);
    let glwe_sk = GlweSecretKey::generate_new_binary(P.glwe_dimension, P.polynomial_size, &mut sgen);
    let big_sk = glwe_sk.clone().into_lwe_secret_key();

    let bsk = par_allocate_and_generate_new_lwe_bootstrap_key(
        &small_sk, &glwe_sk, P.pbs_base_log, P.pbs_level, P.glwe_noise_distribution, modulus, &mut egen);
    let mut fbsk = FourierLweBootstrapKey::new(bsk.input_lwe_dimension(), bsk.glwe_size(),
        bsk.polynomial_size(), bsk.decomposition_base_log(), bsk.decomposition_level_count());
    par_convert_standard_lwe_bootstrap_key_to_fourier(&bsk, &mut fbsk);
    drop(bsk);
    let ksk = allocate_and_generate_new_lwe_keyswitch_key(
        &big_sk, &small_sk, P.ks_base_log, P.ks_level, P.lwe_noise_distribution, modulus, &mut egen);

    // Encoding: 2 message bits + 2 carry bits + 1 padding bit on u64.
    let p_mod = (P.message_modulus.0 * P.carry_modulus.0) as u64; // 16
    let delta = (1u64 << 63) / p_mod;
    let lut = generate_programmable_bootstrap_glwe_lut(P.polynomial_size,
        P.glwe_dimension.to_glwe_size(), p_mod as usize, modulus, delta, |x: u64| (x * 3) % p_mod);

    // Input under the big key (shortint KS_PBS order: keyswitch, then bootstrap).
    let m = 5u64;
    let ct_big = allocate_and_encrypt_new_lwe_ciphertext(&big_sk, Plaintext(m * delta),
        P.glwe_noise_distribution, modulus, &mut egen);
    let mut ct_small = LweCiphertext::new(0u64, small_sk.lwe_dimension().to_lwe_size(), modulus);
    let mut ct_out = LweCiphertext::new(0u64, big_sk.lwe_dimension().to_lwe_size(), modulus);

    keyswitch_lwe_ciphertext(&ksk, &ct_big, &mut ct_small);
    programmable_bootstrap_lwe_ciphertext(&ct_small, &mut ct_out, &lut, &fbsk);
    let dec = decrypt_lwe_ciphertext(&big_sk, &ct_out).0;
    let rounded = SignedDecomposer::new(DecompositionBaseLog(5), DecompositionLevelCount(1))
        .closest_representable(dec) / delta;
    assert_eq!(rounded, (m * 3) % p_mod, "PBS result wrong");

    let reps = 20;
    let t_ks = time(reps, || keyswitch_lwe_ciphertext(&ksk, &ct_big, &mut ct_small));
    let t_pbs = time(reps, || programmable_bootstrap_lwe_ciphertext(&ct_small, &mut ct_out, &lut, &fbsk));

    // Throughput: many independent KS+PBS in parallel across all threads.
    let batch = threads * 8;
    let inputs: Vec<_> = (0..batch).map(|_| ct_big.clone()).collect();
    let t_batch = time(3, || {
        inputs.par_iter().for_each(|c| {
            let mut s = LweCiphertext::new(0u64, small_sk.lwe_dimension().to_lwe_size(), modulus);
            let mut o = LweCiphertext::new(0u64, big_sk.lwe_dimension().to_lwe_size(), modulus);
            keyswitch_lwe_ciphertext(&ksk, c, &mut s);
            programmable_bootstrap_lwe_ciphertext(&s, &mut o, &lut, &fbsk);
        })
    }) / batch as f64;

    let mb = |x: usize| x as f64 * 8.0 / 1e6;
    println!("bsk_fourier_MB={:.1} ksk_MB={:.1}",
        mb(fbsk.as_view().data().len() * 2), mb(ksk.as_ref().len()));
    println!("single_thread_ms keyswitch={:.3} blind_rotate_pbs={:.3} total={:.3}",
        t_ks * 1e3, t_pbs * 1e3, (t_ks + t_pbs) * 1e3);
    println!("all_threads_amortized_ms ks_pbs={:.3} ({} threads, batch {})", t_batch * 1e3, threads, batch);

    // Real operations through the high-level API (default config = same parameters).
    use tfhe::prelude::*;
    use tfhe::{generate_keys, set_server_key, ConfigBuilder, FheUint64};
    let (ck, sk) = generate_keys(ConfigBuilder::default().build());
    set_server_key(sk);
    let a = FheUint64::encrypt(0x1234_5678_9abc_def0u64, &ck);
    let b = FheUint64::encrypt(0x0fed_cba9_8765_4321u64, &ck);
    let t_add = time(5, || { let _ = &a + &b; });
    let t_mul = time(3, || { let _ = &a * &b; });
    let c: u64 = (&a * &b).decrypt(&ck);
    assert_eq!(c, 0x1234_5678_9abc_def0u64.wrapping_mul(0x0fed_cba9_8765_4321u64));
    println!("fheuint64_ms add={:.1} mul={:.1} (all threads)", t_add * 1e3, t_mul * 1e3);
}
