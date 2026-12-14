//! acc0 += a0*b0, acc1 += a0*b1 + a1*b0, acc2 += a1*b1 per limb, all in NTT form (3 degree-2 accumulators).
//! This is the per-pair work of an encrypted dot product with one relinearization at the end.
//! Reports ns per plaintext slot (= per vector element), to compare with a native/JS dot product.
use std::time::Instant;
use tfhe_ntt::prime32::Plan;

fn is_prime(n: u64) -> bool { if n < 2 { return false } let mut d = 2; while d * d <= n { if n % d == 0 { return false } d += 1 } true }

fn main() {
    let n = 1usize << 14; // ring dimension = slots (BGV, t ≡ 1 mod 2N)
    let ell = 3usize;     // 31-bit limbs: enough for one multiplicative level plus margin at t ≈ 2^16
    let elems = 1usize << 20; let cts = elems / n;
    let step = 2 * n as u64; let mut ps = vec![]; let mut p = ((1u64 << 31) / step) * step + 1;
    while ps.len() < ell { p -= step; if is_prime(p) { ps.push(p as u32) } }
    let plans: Vec<Plan> = ps.iter().map(|&q| Plan::try_new(n, q).unwrap()).collect();
    let mut seed = 0x12345678u64; let mut rnd = |q: u32| { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; (seed % q as u64) as u32 };
    // ciphertext pairs: [ct][part][limb][coeff]
    let mk = |rnd: &mut dyn FnMut(u32) -> u32| -> Vec<Vec<Vec<u32>>> { (0..2).map(|_| ps.iter().map(|&q| (0..n).map(|_| rnd(q)).collect()).collect()).collect() };
    let xa: Vec<_> = (0..cts).map(|_| mk(&mut rnd)).collect();
    let yb: Vec<_> = (0..cts).map(|_| mk(&mut rnd)).collect();
    let mut acc: Vec<Vec<Vec<u32>>> = (0..3).map(|_| (0..ell).map(|_| vec![0u32; n]).collect()).collect();
    let mut run = || {
        for c in 0..cts {
            let (a, b) = (&xa[c], &yb[c]);
            for l in 0..ell {
                let pl = &plans[l];
                pl.mul_accumulate(&mut acc[0][l], &a[0][l], &b[0][l]);
                pl.mul_accumulate(&mut acc[1][l], &a[0][l], &b[1][l]);
                pl.mul_accumulate(&mut acc[1][l], &a[1][l], &b[0][l]);
                pl.mul_accumulate(&mut acc[2][l], &a[1][l], &b[1][l]);
            }
        }
    };
    run();
    let reps = 10; let t = Instant::now(); for _ in 0..reps { run() } let dt = t.elapsed().as_secs_f64() / reps as f64;
    println!("N={n} ell={ell} (31-bit) elements={elems} ciphertext pairs={cts}");
    println!("lazy tensor-accumulate: {:.2} ms total, {:.2} ns per element ({:.1} cycles @3GHz)", dt * 1e3, dt * 1e9 / elems as f64, dt * 3e9 / elems as f64);
    println!("(input data: {:.0} MB; one relinearization + EvalSum at the end are O(1) ciphertext ops, excluded)", (2 * cts * 2 * ell * n * 4) as f64 / 1e6);
}
