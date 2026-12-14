//! Toy RNS-BGV over Z_Q[X]/(X^N+1), Q = q_0···q_{L-1}, plaintext modulus t.
//! Ciphertexts stay in NTT form. Multiplication = tensor + relinearization (one RNS-digit
//! decomposition: digit i = c2 mod q_i, key-switching key ksk_i = (-a_i s + t e_i + (Q/q_i)[(Q/q_i)^{-1}]_{q_i} s^2, a_i)).
//! The noise is measured exactly by decrypting with CRT reconstruction (u128 when Q < 2^126).
use std::time::Instant;
use tfhe_ntt::prime64::Plan;

fn mulmod(a: u64, b: u64, m: u64) -> u64 { ((a as u128 * b as u128) % m as u128) as u64 }
fn powmod(mut a: u64, mut e: u64, m: u64) -> u64 { let mut r = 1; a %= m; while e > 0 { if e & 1 == 1 { r = mulmod(r, a, m) } a = mulmod(a, a, m); e >>= 1 } r }
fn inv(a: u64, m: u64) -> u64 { powmod(a, m - 2, m) }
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

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 }
    fn ternary(&mut self) -> i64 { (self.next() % 3) as i64 - 1 }
    fn cbd(&mut self) -> i64 { let x = self.next(); (x & 0xffff).count_ones() as i64 - ((x >> 16) & 0xffff).count_ones() as i64 } // var 8
}

struct Ctx { n: usize, t: u64, qs: Vec<u64>, plans: Vec<Plan> }
type Poly = Vec<Vec<u64>>; // [limb][coeff], NTT form

impl Ctx {
    fn from_signed(&self, v: &[i64], ell: usize) -> Poly {
        (0..ell).map(|i| { let q = self.qs[i]; let mut p: Vec<u64> = v.iter().map(|&x| x.rem_euclid(q as i64) as u64).collect(); self.plans[i].fwd(&mut p); p }).collect()
    }
    fn uniform(&self, r: &mut Rng, ell: usize) -> Poly { (0..ell).map(|i| (0..self.n).map(|_| r.next() % self.qs[i]).collect()).collect() }
    fn add(&self, a: &Poly, b: &Poly) -> Poly { a.iter().zip(b).enumerate().map(|(i, (x, y))| { let q = self.qs[i]; x.iter().zip(y).map(|(u, v)| { let s = u + v; if s >= q { s - q } else { s } }).collect() }).collect() }
    fn sub(&self, a: &Poly, b: &Poly) -> Poly { a.iter().zip(b).enumerate().map(|(i, (x, y))| { let q = self.qs[i]; x.iter().zip(y).map(|(u, v)| if u >= v { u - v } else { u + q - v }).collect() }).collect() }
    fn mul(&self, a: &Poly, b: &Poly) -> Poly { a.iter().zip(b).enumerate().map(|(i, (x, y))| { let mut acc = vec![0u64; self.n]; self.plans[i].mul_accumulate(&mut acc, x, y); acc }).collect() }
    fn scale(&self, a: &Poly, c: &[u64]) -> Poly { a.iter().enumerate().map(|(i, x)| x.iter().map(|u| mulmod(*u, c[i], self.qs[i])).collect()).collect() }
    fn to_coeff(&self, a: &Poly) -> Vec<Vec<u64>> { a.iter().enumerate().map(|(i, x)| { let mut p = x.clone(); self.plans[i].inv(&mut p); self.plans[i].normalize(&mut p); p }).collect() }
    /// CRT-reconstruct centered coefficients (requires Q < 2^126).
    fn centered(&self, a: &Poly) -> Vec<i128> {
        let ell = a.len(); let c = self.to_coeff(a);
        let big_q: u128 = self.qs[..ell].iter().map(|&q| q as u128).product();
        (0..self.n).map(|j| {
            let mut x: u128 = 0;
            for i in 0..ell {
                let q = self.qs[i]; let qi = big_q / q as u128; let qi_mod = (qi % q as u128) as u64;
                let term = mulmod(c[i][j], inv(qi_mod, q), q) as u128;
                x = (x + (term * qi) % big_q) % big_q; // term < 2^36, qi < 2^72
            }
            if x > big_q / 2 { x as i128 - big_q as i128 } else { x as i128 }
        }).collect()
    }
}

struct Ct { c: Vec<Poly> } // c0 + c1 s (+ c2 s^2)

fn main() {
    let n = 1usize << 12;
    let t: u64 = 65537; // t ≡ 1 mod 2N would give full slots; here just a plaintext modulus
    let ell = 3usize; // three 36-bit limbs keep Q < 2^108 for exact u128 CRT
    let qs = primes(36, n, ell);
    let plans = qs.iter().map(|&q| Plan::try_new(n, q).unwrap()).collect();
    let ctx = Ctx { n, t, qs: qs.clone(), plans };
    let mut r = Rng(0x9e3779b97f4a7c15);
    let s_i: Vec<i64> = (0..n).map(|_| r.ternary()).collect();
    let s = ctx.from_signed(&s_i, ell);
    let s2 = ctx.mul(&s, &s);
    let tq: Vec<u64> = qs.iter().map(|&q| t % q).collect();
    let enc = |r: &mut Rng, m: &[i64]| -> Ct {
        let a = ctx.uniform(r, ell);
        let e: Vec<i64> = (0..n).map(|_| r.cbd()).collect();
        let te = ctx.scale(&ctx.from_signed(&e, ell), &tq);
        let mp = ctx.from_signed(m, ell);
        let c0 = ctx.sub(&ctx.add(&te, &mp), &ctx.mul(&a, &s));
        Ct { c: vec![c0, a] }
    };
    // Relinearization keys, one per RNS digit.
    let big_q: u128 = qs.iter().map(|&q| q as u128).product();
    let ksk: Vec<(Poly, Poly)> = (0..ell).map(|i| {
        let qi_hat = big_q / qs[i] as u128;
        let g: Vec<u64> = qs.iter().map(|&q| {
            let qh = (qi_hat % q as u128) as u64;
            let ih = inv((qi_hat % qs[i] as u128) as u64, qs[i]);
            mulmod(qh, ih % q, q) // (Q/q_i)·[(Q/q_i)^{-1} mod q_i]
        }).collect();
        let a = ctx.uniform(&mut r, ell);
        let e: Vec<i64> = (0..n).map(|_| r.cbd()).collect();
        let te = ctx.scale(&ctx.from_signed(&e, ell), &tq);
        let b = ctx.add(&ctx.sub(&te, &ctx.mul(&a, &s)), &ctx.scale(&s2, &g));
        (b, a)
    }).collect();
    let decrypt_noise = |ct: &Ct| -> (Vec<i64>, f64) {
        let l = ct.c[0].len(); let sl: Poly = s[..l].to_vec(); let mut acc = ct.c[0].clone(); let mut sp = sl.clone();
        for k in 1..ct.c.len() { acc = ctx.add(&acc, &ctx.mul(&ct.c[k], &sp)); sp = ctx.mul(&sp, &sl); }
        let l = acc.len();
        let v = ctx.centered(&acc);
        let m: Vec<i64> = v.iter().map(|x| x.rem_euclid(t as i128) as i64).collect();
        let maxv = v.iter().map(|x| x.unsigned_abs()).max().unwrap() as f64;
        let ql: f64 = qs[..l].iter().map(|&q| (q as f64).log2()).sum();
        (m, ql - 1.0 - maxv.log2()) // remaining budget in bits
    };
    let tensor = |a: &Ct, b: &Ct| Ct { c: vec![ctx.mul(&a.c[0], &b.c[0]), ctx.add(&ctx.mul(&a.c[0], &b.c[1]), &ctx.mul(&a.c[1], &b.c[0])), ctx.mul(&a.c[1], &b.c[1])] };
    let relin = |ct: &Ct| -> Ct {
        let c2 = ctx.to_coeff(&ct.c[2]);
        // Accumulate digit products in place: acc_j += NTT_j(c2 mod q_i) * ksk_i[j].
        let mut a0: Poly = (0..ell).map(|_| vec![0u64; n]).collect(); let mut a1 = a0.clone();
        let mut buf = vec![0u64; n];
        for i in 0..ell { for j in 0..ell {
            let qj = qs[j];
            for (b, &x) in buf.iter_mut().zip(&c2[i]) { *b = if x >= qj { x % qj } else { x }; }
            ctx.plans[j].fwd(&mut buf);
            ctx.plans[j].mul_accumulate(&mut a0[j], &buf, &ksk[i].0[j]);
            ctx.plans[j].mul_accumulate(&mut a1[j], &buf, &ksk[i].1[j]);
        } }
        Ct { c: vec![ctx.add(&ct.c[0], &a0), ctx.add(&ct.c[1], &a1)] }
    };
    // BGV modulus switch: drop the top limb q_L; message is multiplied by q_L^{-1} mod t.
    let modswitch = |ct: &Ct| -> Ct {
        let l = ct.c[0].len(); let qt = qs[l - 1];
        let c = ct.c.iter().map(|p| {
            let co = ctx.to_coeff(p);
            let tinv = inv(t % qt, qt);
            // delta = t * [c * t^{-1}]_{q_L} (centered), so delta ≡ c mod q_L and delta ≡ 0 mod t
            let delta: Vec<i64> = co[l - 1].iter().map(|&x| { let y = mulmod(x, tinv, qt) as i64; let y = if y > (qt / 2) as i64 { y - qt as i64 } else { y }; y * t as i64 }).collect();
            let dl = ctx.from_signed(&delta, l - 1);
            let mut out = Vec::new();
            for i in 0..l - 1 {
                let q = qs[i]; let qinv = inv(qt % q, q);
                out.push(p[i].iter().zip(&dl[i]).map(|(a, d)| { let v = if a >= d { a - d } else { a + q - d }; mulmod(v, qinv, q) }).collect::<Vec<u64>>());
            }
            out
        }).collect();
        Ct { c }
    };
    // Relin keys for level ell-1 (Q' = q_0 q_1), built the same way.
    let lq = ell - 1;
    let big_q2: u128 = qs[..lq].iter().map(|&q| q as u128).product();
    let ksk2: Vec<(Poly, Poly)> = (0..lq).map(|i| {
        let qi_hat = big_q2 / qs[i] as u128;
        let g: Vec<u64> = qs[..lq].iter().map(|&q| { let qh = (qi_hat % q as u128) as u64; let ih = inv((qi_hat % qs[i] as u128) as u64, qs[i]); mulmod(qh, ih % q, q) }).collect();
        let a = ctx.uniform(&mut r, lq);
        let e: Vec<i64> = (0..n).map(|_| r.cbd()).collect();
        let te = ctx.scale(&ctx.from_signed(&e, lq), &tq[..lq].to_vec());
        let sl: Poly = s[..lq].to_vec(); let s2l: Poly = s2[..lq].to_vec();
        let b = ctx.add(&ctx.sub(&te, &ctx.mul(&a, &sl)), &ctx.scale(&s2l, &g));
        (b, a)
    }).collect();
    let relin_l = |ct: &Ct| -> Ct {
        let c2 = ctx.to_coeff(&ct.c[2]);
        let mut c0 = ct.c[0].clone(); let mut c1 = ct.c[1].clone();
        for i in 0..lq {
            let d: Vec<i64> = c2[i].iter().map(|&x| x as i64).collect();
            let dp = ctx.from_signed(&d, lq);
            c0 = ctx.add(&c0, &ctx.mul(&dp, &ksk2[i].0));
            c1 = ctx.add(&c1, &ctx.mul(&dp, &ksk2[i].1));
        }
        Ct { c: vec![c0, c1] }
    };
    let m1: Vec<i64> = (0..n as i64).map(|i| i % 7).collect();
    let m2: Vec<i64> = (0..n as i64).map(|i| (i * 3) % 5).collect();
    let c1 = enc(&mut r, &m1); let c2 = enc(&mut r, &m2);
    let (d1, b1) = decrypt_noise(&c1);
    assert_eq!(d1, m1);
    println!("N={n} t={t} ell={ell} logQ={:.1}  fresh budget={:.1} bits", (big_q as f64).log2(), b1);
    let c3 = relin(&tensor(&c1, &c2));
    let (d3, b3) = decrypt_noise(&c3);
    // expected: negacyclic product mod t
    let mut want = vec![0i64; n];
    for i in 0..n { if m1[i] == 0 { continue } for j in 0..n { let k = i + j; let v = m1[i] * m2[j]; if k < n { want[k] += v } else { want[k - n] -= v } } }
    let want: Vec<i64> = want.iter().map(|x| x.rem_euclid(t as i64)).collect();
    println!("after mul+relin: correct={} budget={:.1} bits (consumed {:.1})", d3 == want, b3, b1 - b3);
    // Same with modulus switching first (standard BGV: switch, then multiply).
    let s1 = modswitch(&c1); let s2_ = modswitch(&c2);
    let (_, bs) = decrypt_noise(&s1);
    let c4 = modswitch(&relin_l(&tensor(&s1, &s2_)));
    let (d4, b4) = decrypt_noise(&c4);
    // message factor: each modswitch multiplies by q_top^{-1} mod t
    let f1 = inv(qs[2] % t, t); let f2 = inv(qs[1] % t, t);
    let factor = mulmod(mulmod(f1, f1, t), f2, t);
    let want4: Vec<i64> = want.iter().map(|&x| mulmod(x as u64, factor, t) as i64).collect();
    println!("modswitch path: fresh budget at ell=3 {:.1}; after switch {:.1}; mul+relin+switch -> ell=1 budget {:.1}, correct={}", b1, bs, b4, d4 == want4);
    let reps = 20;
    let t0 = Instant::now(); for _ in 0..reps { let _ = tensor(&c1, &c2); } let tt = t0.elapsed().as_secs_f64() / reps as f64;
    let c3t = tensor(&c1, &c2);
    let t0 = Instant::now(); for _ in 0..reps { let _ = relin(&c3t); } let tr = t0.elapsed().as_secs_f64() / reps as f64;
    println!("tensor {:.0} us, relin {:.0} us  => cycles/coeff @3GHz: tensor {:.1}, relin {:.1}", tt * 1e6, tr * 1e6, tt * 3e9 / n as f64, tr * 3e9 / n as f64);
}
