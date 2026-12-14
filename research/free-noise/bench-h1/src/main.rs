//! H1 microbenchmark: RNS ring primitives at N = 2^16 (single thread), composed into
//! per-slot costs of BGV-style add, plaintext-scalar mul and ciphertext mul + hybrid key switch.
use std::time::Instant;
use tfhe_ntt::prime64::Plan;

fn mulmod(a: u64, b: u64, m: u64) -> u64 { ((a as u128 * b as u128) % m as u128) as u64 }
fn powmod(mut a: u64, mut e: u64, m: u64) -> u64 { let mut r = 1; a %= m; while e > 0 { if e & 1 == 1 { r = mulmod(r, a, m) } a = mulmod(a, a, m); e >>= 1 } r }
fn is_prime(n: u64) -> bool {
    if n < 2 { return false }
    for p in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] { if n % p == 0 { return n == p } }
    let (mut d, mut s) = (n - 1, 0); while d % 2 == 0 { d /= 2; s += 1 }
    'w: for a in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        let mut x = powmod(a, d, n); if x == 1 || x == n - 1 { continue }
        for _ in 1..s { x = mulmod(x, x, n); if x == n - 1 { continue 'w } }
        return false
    }
    true
}
fn primes(bits: u32, n: usize, count: usize) -> Vec<u64> {
    let step = 2 * n as u64; let mut p = ((1u64 << bits) / step) * step + 1; let mut v = vec![];
    while v.len() < count { p -= step; if is_prime(p) { v.push(p) } }
    v
}
fn time<F: FnMut()>(reps: usize, mut f: F) -> f64 { f(); let t = Instant::now(); for _ in 0..reps { f() } t.elapsed().as_secs_f64() / reps as f64 }

fn main() {
    let n = 1usize << 16;
    let slots = n / 2; // BGV with t ≡ 1 mod 2N gives N slots; use N/2 to be conservative (CKKS-like)
    let p = primes(50, n, 1)[0];
    let plan = Plan::try_new(n, p).expect("plan");
    let mut a: Vec<u64> = (0..n as u64).map(|i| (i * 2654435761) % p).collect();
    let b: Vec<u64> = (0..n as u64).map(|i| (i * 40503 + 7) % p).collect();
    let mut acc = vec![0u64; n];
    let reps = 200;
    let t_ntt = time(reps, || plan.fwd(&mut a));
    let t_intt = time(reps, || plan.inv(&mut a));
    let t_mac = time(reps, || plan.mul_accumulate(&mut acc, &a, &b));
    let t_add = time(reps, || for (x, y) in a.iter_mut().zip(&b) { let s = *x + *y; *x = if s >= p { s - p } else { s } });
    let ghz = 3.0e9;
    println!("N={n} p={p} (50-bit)  per-limb: ntt={:.1}us intt={:.1}us mulacc={:.1}us add={:.1}us",
        t_ntt * 1e6, t_intt * 1e6, t_mac * 1e6, t_add * 1e6);
    println!("per-limb per-coefficient cycles @3GHz: ntt={:.1} mulacc={:.2} add={:.2}",
        t_ntt * ghz / n as f64, t_mac * ghz / n as f64, t_add * ghz / n as f64);
    // 31-bit primes (AVX2 has a native 32x32->64 multiply)
    {
        let p32 = primes(31, n, 1)[0] as u32;
        let plan32 = tfhe_ntt::prime32::Plan::try_new(n, p32).expect("plan32");
        let mut a32: Vec<u32> = (0..n as u32).map(|i| i.wrapping_mul(2654435761) % p32).collect();
        let b32: Vec<u32> = (0..n as u32).map(|i| (i * 40503 + 7) % p32).collect();
        let mut acc32 = vec![0u32; n];
        let t1 = time(reps, || plan32.fwd(&mut a32));
        let t2 = time(reps, || plan32.mul_accumulate(&mut acc32, &a32, &b32));
        println!("31-bit prime {p32}: ntt={:.1}us ({:.1} cyc/coeff) mulacc={:.1}us ({:.2} cyc/coeff); per modulus bit vs 50-bit: ntt x{:.2}",
            t1 * 1e6, t1 * ghz / n as f64, t2 * 1e6, t2 * ghz / n as f64, (t1 / 31.0) / (t_ntt / 50.0));
    }
    println!("\nell | ct add | pt-scalar mul | ct mul+relin (hybrid, dnum=3)  -- cycles per slot (slots={slots})");
    for ell in [2usize, 4, 8, 16, 24] {
        let l = ell as f64;
        let add = 2.0 * l * t_add;                 // two polynomials
        let ptmul = 2.0 * l * t_mac;               // NTT-domain pointwise
        // Hybrid key switching (dnum digits, k = ceil(ell/dnum) special primes), all in limb units:
        let dnum = 3.0f64.min(l); let k = (l / dnum).ceil();
        let tensor = 4.0 * l * t_mac;
        let ks = l * t_intt                       // c2 to coefficient form
            + dnum * (l + k) * t_ntt              // ModUp: each digit extended to ell+k limbs
            + 2.0 * dnum * (l + k) * t_mac        // inner product with 2 key polys
            + 2.0 * (l + k) * t_intt + 2.0 * l * t_ntt; // ModDown
        let mul = tensor + ks;
        let c = |t: f64| t * ghz / slots as f64;
        println!("{:3} | {:7.2} | {:13.2} | {:10.1}", ell, c(add), c(ptmul), c(mul));
    }
}
