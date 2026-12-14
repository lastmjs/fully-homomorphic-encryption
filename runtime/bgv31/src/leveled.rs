//! Leveled BGV with relinearization and modulus switching (design note 13), so the server can go deeper
//! than the relin-free degree limit without the client.
//!
//! Ciphertexts have a runtime number of limbs (level). Moduli: q_0 > q_1 > ... > q_{L-1} (31-bit,
//! NTT-friendly) plus a special prime P used only inside key switching.
//! - mul: tensor product -> 3 parts, then `relin` (hybrid key switching, digits = RNS limbs, through P).
//! - mod_switch: drop the last limb q_k. The message picks up a factor q_k^-1 mod t, tracked in `fac`.
//! Both divisions use the BGV correction delta = t * [t^-1 x]_d (delta = x mod d, delta = 0 mod t), so the
//! plaintext survives exactly and the added noise is about t * |s|_1.
//! Each level spends about log2(t) + 10 bits of a 31-bit limb, so this needs a small plaintext modulus
//! (t = 65537, the default build); with the tbig builds (t ~ 2^30) a mod switch cannot absorb the noise.
use super::{is_prime, powmod, Rng, N, T};
use tfhe_ntt::prime32::Plan;

/// Most parts a relin-free ciphertext may have (degree MAXP - 1).
pub const MAXP: usize = 17;
pub struct LPlain { limbs: Vec<Vec<u32>> }
/// Galois keys for sum_slots: (g, key) pairs.
pub struct GKeys { keys: Vec<(usize, Evk)> }
/// a(X) -> a(X^g) on coefficients (negacyclic: X^N = -1).
fn aut_coeffs(a: &[i64], g: usize) -> Vec<i64> {
    let mut o = vec![0i64; N]; for (i, &v) in a.iter().enumerate() { let e = i * g % (2 * N); if e < N { o[e] = v } else { o[e - N] = -v } } o
}
pub struct LCtx {
    pub qs: Vec<u32>, // q_0..q_{L-1}
    pub t: u32,       // plaintext modulus
    pub pp: Vec<u32>, // special primes (P = their product; alpha of them)
    plans: Vec<Plan>, // L + alpha plans; the last alpha are P's
    tplan: Plan,
    s: Vec<Vec<u32>>,   // secret in NTT form per modulus (L + 1)
    s2: Vec<Vec<u32>>,  // s^2 (decryption of 3-part ciphertexts)
    s_r: Vec<Vec<u32>>, // s * 2^32 mod q per ciphertext modulus (one Montgomery step for a * s)
    spow: Vec<Vec<Vec<u32>>>, // s^k, k = 0..=MAXP-1, per ciphertext modulus (decryption of relin-free ciphertexts)
    ms: Vec<M>,         // arithmetic per modulus (L + alpha)
    sk: Vec<i8>,        // secret, coefficient form (export)
    pub keyless: bool,  // server-side context (no secret)
    perms: std::sync::Mutex<std::collections::HashMap<(usize, usize), std::sync::Arc<Vec<u32>>>>, // automorphism slot maps
    rng: Rng,
}
impl Drop for LCtx { fn drop(&mut self) {
    for v in self.s.iter_mut().chain(self.s2.iter_mut()).chain(self.s_r.iter_mut()) { for z in v.iter_mut() { unsafe { std::ptr::write_volatile(z, 0) } } }
    for k in self.spow.iter_mut() { for v in k.iter_mut() { for z in v.iter_mut() { unsafe { std::ptr::write_volatile(z, 0) } } } }
    for z in self.sk.iter_mut() { unsafe { std::ptr::write_volatile(z, 0) } } } }
/// Key-switching key for s^2: per digit i, (b_i, a_i) over the L + 1 moduli, stored times R (Montgomery).
pub struct Evk { b: Vec<Vec<Vec<u32>>>, a: Vec<Vec<Vec<u32>>>, alpha: usize, t: u32 } // [digit][modulus][coeff]
/// Worker threads for the per-limb loops: FHE_THREADS (default 1, i.e. sequential), set once per process.
/// With 1 (the default) no pool is made and loops run sequentially, so concurrent callers (async calls on the
/// libuv pool) never queue behind one rayon worker.
fn pool() -> bool { static P: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *P.get_or_init(|| { let n = std::env::var("FHE_THREADS").ok().and_then(|v| v.parse::<usize>().ok()).unwrap_or(1).clamp(1, 256);
        n > 1 && rayon::ThreadPoolBuilder::new().num_threads(n).build_global().is_ok() }) }
/// Jobs running now on the caller's own threads (the Node binding counts its async jobs). With FHE_ADAPTIVE set,
/// per-limb loops use the pool only while at most one job runs (the serial tail of a program), so they never
/// compete with a busy libuv pool.
static INFLIGHT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[no_mangle] pub extern "C" fn lbgv_job(begin: bool) { use std::sync::atomic::Ordering::Relaxed; if begin { INFLIGHT.fetch_add(1, Relaxed); } else { INFLIGHT.fetch_sub(1, Relaxed); } }
fn adaptive() -> bool { static A: std::sync::OnceLock<bool> = std::sync::OnceLock::new(); *A.get_or_init(|| std::env::var("FHE_ADAPTIVE").map_or(false, |v| v != "0")) }
fn par() -> bool { pool() && (!adaptive() || INFLIGHT.load(std::sync::atomic::Ordering::Relaxed) <= 1) }
fn pmap<T: Send>(n: usize, f: impl Fn(usize) -> T + Sync + Send) -> Vec<T> { use rayon::prelude::*; if par() { (0..n).into_par_iter().map(f).collect() } else { (0..n).map(f).collect() } }
fn pjoin<A: Send, B: Send>(a: impl FnOnce() -> A + Send, b: impl FnOnce() -> B + Send) -> (A, B) { if par() { rayon::join(a, b) } else { (a(), b()) } }
#[derive(Clone)]
pub struct LCt {
    pub parts: Vec<Vec<Vec<u32>>>, // parts x limbs x N, NTT form; limbs = level
    pub fac: u32,                  // decrypts to fac * m (mod t)
}
impl LCt { pub fn level(&self) -> usize { self.parts[0].len() } }

#[inline(always)] fn mm(a: u32, b: u32, q: u32) -> u32 { (a as u64 * b as u64 % q as u64) as u32 } // setup / scalars only
/// Division-free arithmetic mod one 31-bit prime (Montgomery, R = 2^32).
#[derive(Clone, Copy)] struct M { q: u32, qn: u32, r2: u64 }
impl M {
    fn new(q: u32) -> M { let mut x: u32 = 1; for _ in 0..5 { x = x.wrapping_mul(2u32.wrapping_sub(q.wrapping_mul(x))) } M { q, qn: x.wrapping_neg(), r2: ((1u128 << 64) % q as u128) as u64 } }
    #[inline(always)] fn mont(&self, x: u64) -> u64 { let k = (x as u32).wrapping_mul(self.qn); (x + k as u64 * self.q as u64) >> 32 } // x < q 2^32 -> < 2q
    #[inline(always)] fn red(&self, x: u64) -> u64 { if x >= self.q as u64 { x - self.q as u64 } else { x } }
    /// exact a * b mod q
    #[inline(always)] fn mul(&self, a: u32, b: u32) -> u32 { self.red(self.mont(self.red(self.mont(a as u64 * b as u64)) * self.r2)) as u32 }
}
#[inline(always)] fn ad(a: u32, b: u32, q: u32) -> u32 { let s = a + b; if s >= q { s - q } else { s } }
/// a + b mod q elementwise, branch-free (min(s, s - q) picks the reduced value; vectorizes).
fn add_vec(a: &[u32], b: &[u32], q: u32) -> Vec<u32> { a.iter().zip(b).map(|(&x, &y)| { let s = x + y; s.min(s.wrapping_sub(q)) }).collect() }
#[inline(always)] fn sb(a: u32, b: u32, q: u32) -> u32 { if a >= b { a - b } else { a + q - b } }
fn inv(a: u64, m: u64) -> u64 { powmod(a % m, m - 2, m) }
/// k mod t as a centered integer (|k| <= t/2): ciphertext scalars multiply the noise by this integer.
fn ctr(k: u32, t: u32) -> i64 { if k > t / 2 { k as i64 - t as i64 } else { k as i64 } }
fn tinv(a: u64, t: u32) -> u32 { powmod(a % t as u64, t as u64 - 2, t as u64) as u32 }

impl LCtx {
    /// L ciphertext limbs (31-bit primes) plus one special prime.
    pub fn new(levels: usize) -> LCtx { Self::new_t(levels, T) }
    /// Plaintext modulus t: a prime = 1 mod 2N (batching), below 2^20 (the noise budget of 31-bit levels); e.g.
    /// 65537 or 163841, so two contexts give CRT over t1 t2 ~ 2^33.
    pub fn valid_t(t: u32) -> bool { t >= 3 && t < (1 << 20) && t as u64 % (2 * N as u64) == 1 && is_prime(t as u64) }
    pub fn new_t(levels: usize, t: u32) -> LCtx { assert!(Self::valid_t(t), "bad plaintext modulus"); let mut rng = Rng::new(); let sk: Vec<i8> = (0..N).map(|_| rng.ternary() as i8).collect(); Self::with_secret(levels, sk, t) }
    fn with_secret(levels: usize, sk: Vec<i8>, t: u32) -> LCtx {
        let step = 2 * N as u64; let mut ps = vec![]; let mut p = ((1u64 << 31) / step) * step + 1;
        let alpha = Self::alpha(levels);
        while ps.len() < levels + alpha { p -= step; if is_prime(p) { ps.push(p as u32) } }
        let plans: Vec<Plan> = ps.iter().map(|&q| Plan::try_new(N, q).unwrap()).collect();
        let rng = Rng::new();
        let sc: Vec<i64> = sk.iter().map(|&x| x as i64).collect();
        let mut c = LCtx { qs: ps[..levels].to_vec(), pp: ps[levels..].to_vec(), plans, t, tplan: Plan::try_new(N, t).unwrap(), s: vec![], s2: vec![], s_r: vec![], spow: vec![], ms: ps.iter().map(|&q| M::new(q)).collect(), sk, keyless: false, perms: Default::default(), rng };
        c.s = (0..c.nmod()).map(|j| c.ntt_of(&sc, j)).collect();
        c.s_r = (0..levels).map(|j| { let q = c.modulus(j); let r = ((1u64 << 32) % q as u64) as u32; c.s[j].iter().map(|&x| mm(x, r, q)).collect() }).collect();
        c.s2 = (0..levels).map(|j| { let q = c.modulus(j); c.s[j].iter().map(|&x| mm(x, x, q)).collect() }).collect();
        let mut spow = vec![(0..levels).map(|_| vec![1u32; N]).collect::<Vec<Vec<u32>>>()];
        for k in 1..MAXP { let prev = &spow[k - 1]; let nx = (0..levels).map(|j| { let q = c.modulus(j); (0..N).map(|i| mm(prev[j][i], c.s[j][i], q)).collect() }).collect(); spow.push(nx); }
        c.spow = spow;
        c
    }
    pub fn levels(&self) -> usize { self.qs.len() }
    fn modulus(&self, j: usize) -> u32 { if j < self.qs.len() { self.qs[j] } else { self.pp[j - self.qs.len()] } }
    /// Number of moduli: L ciphertext primes + alpha special primes.
    fn nmod(&self) -> usize { self.qs.len() + self.pp.len() }
    /// Key-switching digit size (primes per digit) = number of special primes. One digit when L + L primes fit
    /// the 14-prime budget (31 * 14 = 434 <= 438 bits for 128-bit security at N = 2^14), else as many as fit.
    pub fn alpha(levels: usize) -> usize { levels.min(14usize.saturating_sub(levels)).max(1) }
    /// Number of key-switching digits.
    pub fn digits(&self) -> usize { self.qs.len().div_ceil(self.pp.len()) }
    /// NTT of an integer polynomial reduced mod modulus j (j = L is P).
    fn ntt_of(&self, v: &[i64], j: usize) -> Vec<u32> { let q = self.modulus(j) as i64;
        // |x| < q (always for messages, errors and secrets): one conditional add instead of a 64-bit division
        let mut p: Vec<u32> = v.iter().map(|&x| if x.unsigned_abs() < q as u64 { (x + ((x >> 63) & q)) as u32 } else { x.rem_euclid(q) as u32 }).collect();
        self.plans[j].fwd(&mut p); p }
    fn intt(&self, v: &[u32], j: usize) -> Vec<u32> { let mut p = v.to_vec(); self.plans[j].inv(&mut p); self.plans[j].normalize(&mut p); p }
    fn encode(&self, m: &[i64]) -> Vec<i64> {
        let mut p: Vec<u32> = (0..N).map(|i| if i < m.len() { m[i].rem_euclid(self.t as i64) as u32 } else { 0 }).collect();
        self.tplan.inv(&mut p); self.tplan.normalize(&mut p);
        p.into_iter().map(|x| if x > self.t / 2 { x as i64 - self.t as i64 } else { x as i64 }).collect()
    }
    /// Fresh encryption at the top level: c1 = a, c0 = -a s + t e + m.
    pub fn encrypt(&mut self, m: &[i64]) -> LCt { let mut rng = std::mem::replace(&mut self.rng, Rng::new()); let c = self.encrypt_with(m, &mut rng); self.rng = rng; c }
    /// Mask limbs expanded from a 32-byte seed (ChaCha20, nonce = limb index): fresh ciphertexts travel as seed + c0.
    fn expand_mask(&self, seed: &[u8; 32], lv: usize) -> Vec<Vec<u32>> {
        (0..lv).map(|j| { let mut nonce = [0u8; 12]; nonce[0] = j as u8; let mut st = crate::chacha::Stream::new(*seed, nonce); let q = self.qs[j];
            let mut v = vec![0u32; N]; st.fill_below(q, &mut v); v }).collect() }
    /// Fresh encryption serialized compactly (BGS1: the mask as its seed, half the bytes). Reads the context only.
    pub(crate) fn encrypt_seeded_bytes(&self, m: &[i64], rng: &mut Rng) -> Vec<u8> {
        let seed: [u8; 32] = core::array::from_fn(|_| rng.u32() as u8);
        let pm = self.encode(m); let er = rng.cbd_vec(N); let te: Vec<i64> = (0..N).map(|i| pm[i] + self.t as i64 * er[i]).collect();
        let l = self.levels(); let mask = self.expand_mask(&seed, l);
        let mut o = Vec::with_capacity(56 + l * N * 4); o.extend_from_slice(b"BGS1");
        for v in [N as u32, self.t, l as u32, 2, 1] { o.extend_from_slice(&v.to_le_bytes()) } o.extend_from_slice(&seed);
        for (j, a) in mask.iter().enumerate() { let q = self.qs[j]; let m = self.ms[j]; let e = self.ntt_of(&te, j); let sr = &self.s_r[j];
            for i in 0..N { o.extend_from_slice(&sb(e[i], m.red(m.mont(a[i] as u64 * sr[i] as u64)) as u32, q).to_le_bytes()) } }
        o }
    /// Encryption that only reads the context (its own randomness): safe to run on several threads at once.
    pub(crate) fn encrypt_with(&self, m: &[i64], rng: &mut Rng) -> LCt {
        let pm = self.encode(m); let er = rng.cbd_vec(N); let te: Vec<i64> = (0..N).map(|i| pm[i] + self.t as i64 * er[i]).collect();
        let l = self.levels(); let (mut c0, mut c1) = (vec![], vec![]);
        for j in 0..l { let q = self.qs[j]; let m = self.ms[j]; let mut a = vec![0u32; N]; rng.fill_below(q, &mut a); let e = self.ntt_of(&te, j);
            let sr = &self.s_r[j]; c0.push((0..N).map(|i| sb(e[i], m.red(m.mont(a[i] as u64 * sr[i] as u64)) as u32, q)).collect()); c1.push(a); }
        LCt { parts: vec![c0, c1], fac: 1 }
    }
    /// Key-switching key for s^2 -> s (generated by the key holder, sent to the server).
    pub fn evk(&mut self) -> Evk { let t = self.s2.clone(); self.ksk(&t) }
    /// Key-switching key from target secret `tgt` (NTT form, every modulus incl. P) to s.
    /// Digit g (primes g*alpha .. min((g+1)*alpha, L)) encrypts P * 1_g * tgt under s: its gadget is P mod each
    /// prime of the group and 0 mod every other prime (and mod P), so sum_g d_g * gadget_g = P * c for any
    /// digits d_g = c mod the group's primes (the basis-conversion overflow u * Q_g vanishes mod QP).
    fn ksk(&mut self, tgt: &[Vec<u32>]) -> Evk {
        let (l, al) = (self.levels(), self.pp.len()); let (mut bs, mut as_) = (vec![], vec![]);
        for g in 0..self.digits() {
            let e: Vec<i64> = self.rng.cbd_vec(N).into_iter().map(|v| self.t as i64 * v).collect();
            let (mut b, mut a) = (vec![], vec![]);
            for j in 0..self.nmod() { let q = self.modulus(j); let aj: Vec<u32> = (0..N).map(|_| self.rng.below(q)).collect(); let ej = self.ntt_of(&e, j);
                let ing = j < l && j / al == g;
                let pm = self.pp.iter().fold(1u32, |acc, &p| mm(acc, (p as u64 % q as u64) as u32, q)); // P mod q
                let r = ((1u64 << 32) % q as u64) as u32; // store b, a times R so key switching needs one Montgomery step
                b.push((0..N).map(|k| { let mut v = sb(ej[k], mm(aj[k], self.s[j][k], q), q); if ing { v = ad(v, mm(pm, tgt[j][k], q), q) } mm(v, r, q) }).collect());
                a.push(aj.iter().map(|&v| mm(v, r, q)).collect()); }
            bs.push(b); as_.push(a);
        }
        Evk { b: bs, a: as_, alpha: al, t: self.t }
    }
    pub fn decrypt(&self, c: &LCt) -> Vec<i64> {
        let l = c.level(); let qs = &self.qs[..l];
        let limbs: Vec<Vec<u32>> = (0..l).map(|j| { let q = qs[j];
            assert!(c.parts.len() <= MAXP, "too many parts to decrypt");
            let m = self.ms[j];
            let v: Vec<u32> = (0..N).map(|i| { let mut acc = c.parts[0][j][i];
                for k in 1..c.parts.len() { acc = ad(acc, m.mul(c.parts[k][j][i], self.spow[k][j][i]), q) } acc }).collect();
            self.intt(&v, j) }).collect();
        // Garner: mixed-radix digits, centered against (Q-1)/2, then mod t.
        let q: Vec<u64> = qs.iter().map(|&x| x as u64).collect(); let t = self.t as u64;
        let invs: Vec<Vec<u64>> = (0..l).map(|i| (0..i).map(|j| inv(q[j], q[i])).collect()).collect();
        let pref_t: Vec<u64> = (0..l).map(|i| q[..i].iter().fold(1u64, |a, &b| a * (b % t) % t)).collect();
        let q_mod_t = q.iter().fold(1u64, |a, &b| a * (b % t) % t);
        let garner = |r: &[u64]| -> Vec<u64> { let mut v = vec![0u64; l];
            for i in 0..l { let mut x = r[i]; for j in 0..i { let vj = v[j] % q[i]; x = (x + q[i] - vj) % q[i] * invs[i][j] % q[i]; } v[i] = x; } v };
        let half = garner(&(0..l).map(|i| (q[i] - 1) / 2).collect::<Vec<_>>());
        let coeffs: Vec<u32> = (0..N).map(|k| {
            let v = garner(&(0..l).map(|i| limbs[i][k] as u64).collect::<Vec<_>>());
            let mut gt = false; for i in (0..l).rev() { if v[i] != half[i] { gt = v[i] > half[i]; break } }
            let mut m = 0u64; for i in 0..l { m = (m + v[i] % t * pref_t[i]) % t } if gt { m = (m + t - q_mod_t) % t }
            m as u32 }).collect();
        let mut p = coeffs; self.tplan.fwd(&mut p);
        let finv = tinv(c.fac as u64, self.t) as u64;
        p.into_iter().map(|x| { let x = (x as u64 * finv % t) as i64; if x > self.t as i64 / 2 { x - self.t as i64 } else { x } }).collect()
    }

    // ---------------- server side (no secret) ----------------
    pub fn add(&self, x: &LCt, y: &LCt) -> LCt {
        assert!(x.level() == y.level() && x.fac == y.fac, "operands must be at the same level and factor");
        let n = x.parts.len().max(y.parts.len());
        let parts = (0..n).map(|p| (0..x.level()).map(|j| { let q = self.qs[j];
            match (x.parts.get(p), y.parts.get(p)) { (Some(a), Some(b)) => add_vec(&a[j], &b[j], q), (Some(a), None) => a[j].clone(), (None, Some(b)) => b[j].clone(), _ => unreachable!() } }).collect()).collect();
        LCt { parts, fac: x.fac }
    }
    /// Bring two ciphertexts to a common level and message factor, keeping the noise growth small:
    /// - different levels: the higher one is scaled by k = fac_lo / fac_hi' (any size) *before* being switched
    ///   down, so the switch divides the extra noise away;
    /// - same level: both are scaled by a short pair (k1, k2), k1 fac_x = k2 fac_y (mod t), found by 2-D lattice
    ///   reduction, so |k1|, |k2| ~ sqrt(t) instead of up to t/2.
    pub fn align(&self, x: &LCt, y: &LCt) -> (LCt, LCt) {
        let (hi_is_x, (hi, lo)) = if x.level() >= y.level() { (true, (x, y)) } else { (false, (y, x)) };
        if hi.level() > lo.level() {
            let mut f = hi.fac; for j in lo.level()..hi.level() { f = mm(f, tinv(self.qs[j] as u64, self.t), self.t) } // factor after switching
            let k = mm(lo.fac, tinv(f as u64, self.t), self.t);
            let mut h = self.mul_const(hi, ctr(k, self.t)); h.fac = mm(hi.fac, k, self.t); // encoded value fac m -> fac k m
            while h.level() > lo.level() { h = self.mod_switch(&h) }
            debug_assert_eq!(h.fac, lo.fac);
            let l = LCt { parts: lo.parts.clone(), fac: lo.fac };
            return if hi_is_x { (h, l) } else { (l, h) };
        }
        if x.fac == y.fac { return (LCt { parts: x.parts.clone(), fac: x.fac }, LCt { parts: y.parts.clone(), fac: y.fac }) }
        // short (k1, k2) with k1 = r k2 (mod t), r = fac_y / fac_x: Gauss-reduce the basis (1, r), (0, t)
        let r = mm(y.fac, tinv(x.fac as u64, self.t), self.t) as i64; let t = self.t as i64;
        let (mut u, mut v) = ((1i64, r), (0i64, t));
        let n2 = |a: (i64, i64)| a.0 as i128 * a.0 as i128 + a.1 as i128 * a.1 as i128;
        loop { if n2(u) > n2(v) { std::mem::swap(&mut u, &mut v) }
            let dot = u.0 as i128 * v.0 as i128 + u.1 as i128 * v.1 as i128; let q = ((dot as f64) / (n2(u) as f64)).round() as i64;
            if q == 0 { break } v = (v.0 - q * u.0, v.1 - q * u.1); }
        let (k2, k1) = u; // k1 = r k2 (mod t): x k1 and y k2 then carry fac_x k1 = fac_y k2
        let mut a = self.mul_const(x, k1); let mut b = self.mul_const(y, k2);
        let f = mm(x.fac, (k1.rem_euclid(t)) as u32, self.t); a.fac = f; b.fac = f; (a, b)
    }
    /// Multiply every coefficient by a (signed) integer constant k; the message is multiplied by k and the
    /// factor is unchanged (callers that re-label the factor instead do so themselves).
    pub fn mul_const(&self, x: &LCt, k: i64) -> LCt {
        let parts = x.parts.iter().map(|p| p.iter().enumerate().map(|(j, limb)| { let m = self.ms[j]; let kq = k.rem_euclid(m.q as i64) as u32; limb.iter().map(|&z| m.mul(z, kq)).collect() }).collect()).collect();
        LCt { parts, fac: x.fac }
    }
    /// Tensor product of two 2-part ciphertexts -> 3 parts (relinearize next).
    pub fn mul_raw(&self, x: &LCt, y: &LCt) -> LCt {
        assert!(x.level() == y.level() && x.parts.len() == 2 && y.parts.len() == 2);
        let mut parts = vec![vec![], vec![], vec![]];
        // vectorized: Montgomery products accumulated in u64 (mac2), then one reduction that also undoes R^-1 (c = R^3)
        let limbs = pmap(x.level(), |j| { let m = self.ms[j]; let (a0, a1, b0, b1) = (&x.parts[0][j], &x.parts[1][j], &y.parts[0][j], &y.parts[1][j]);
            let r3 = (m.r2 as u128 * ((1u128 << 32) % m.q as u128) % m.q as u128) as u64;
            let (mut o0, mut o1, mut o2) = (vec![0u64; N], vec![0u64; N], vec![0u64; N]);
            mac2(&mut o0, &mut o1, a0, b0, b1, m); mac2(&mut o2, &mut o1, a1, b1, b0, m);
            [reduce_u64_c(&o0, m, r3), reduce_u64_c(&o1, m, r3), reduce_u64_c(&o2, m, r3)] });
        for [p0, p1, p2] in limbs { parts[0].push(p0); parts[1].push(p1); parts[2].push(p2) }
        LCt { parts, fac: mm(x.fac, y.fac, self.t) }
    }
    /// Plaintext slots encoded for multiplication: NTT form in every ciphertext limb (public: no secret needed).
    pub fn encode_plain(&self, m: &[i64]) -> LPlain {
        // a constant in every slot is the constant polynomial: its NTT is that constant everywhere (no transform)
        if m.len() == N && m.iter().all(|&v| v.rem_euclid(self.t as i64) == m[0].rem_euclid(self.t as i64)) {
            let c = m[0].rem_euclid(self.t as i64); let c = if c > self.t as i64 / 2 { c - self.t as i64 } else { c };
            return LPlain { limbs: (0..self.levels()).map(|j| vec![c.rem_euclid(self.qs[j] as i64) as u32; N]).collect() } }
        let pm = self.encode(m); LPlain { limbs: (0..self.levels()).map(|j| self.ntt_of(&pm, j)).collect() } }
    /// x * p slotwise, then a mod switch (a plaintext product grows the noise by about log2(t) + 7 bits, about
    /// a limb). Factor unchanged by the product.
    pub fn mul_plain(&self, x: &LCt, p: &LPlain) -> LCt {
        assert!(x.level() >= 2, "levels exhausted");
        let parts = x.parts.iter().map(|pt| (0..x.level()).map(|j| { let m = self.ms[j]; let (a, b) = (&pt[j], &p.limbs[j]); (0..N).map(|i| m.mul(a[i], b[i])).collect() }).collect()).collect();
        self.mod_switch(&LCt { parts, fac: x.fac })
    }
    /// x + m slotwise (m is scaled by x's factor so the sum decrypts to x + m). No level is used.
    pub fn add_plain(&self, x: &LCt, m: &[i64]) -> LCt {
        if m.len() == N && m.iter().all(|&v| (v - m[0]).rem_euclid(self.t as i64) == 0) { return self.add_const(x, m[0]) }
        let f = x.fac as i64; let pm = self.encode(&m.iter().map(|&v| (v.rem_euclid(self.t as i64) * f) % self.t as i64).collect::<Vec<_>>());
        let mut parts: Vec<Vec<Vec<u32>>> = x.parts.clone();
        for j in 0..x.level() { let q = self.qs[j]; let e = self.ntt_of(&pm, j); for i in 0..N { parts[0][j][i] = ad(parts[0][j][i], e[i], q) } }
        LCt { parts, fac: x.fac }
    }
    /// x + c in every slot: the constant polynomial c * fac, whose NTT is that constant everywhere (no transform).
    pub fn add_const(&self, x: &LCt, c: i64) -> LCt {
        let v = ctr(((c.rem_euclid(self.t as i64) as u64 * x.fac as u64) % self.t as u64) as u32, self.t);
        let mut parts = x.parts.clone();
        for j in 0..x.level() { let q = self.qs[j]; let vq = v.rem_euclid(q as i64) as u32; if vq == 0 { continue } for z in parts[0][j].iter_mut() { *z = ad(*z, vq, q) } }
        LCt { parts, fac: x.fac }
    }
    /// sum_i x_i * p_i (plaintext weights) with fused accumulation and one mod switch: a matrix row times an
    /// encrypted vector.
    pub fn dot_plain(&self, xs: &[&LCt], ps: &[&LPlain]) -> LCt {
        assert!(!xs.is_empty() && xs.len() == ps.len() && xs.len() < 1 << 30);
        let lo = xs.iter().map(|c| c.level()).min().unwrap(); assert!(lo >= 2, "levels exhausted");
        let mut f = xs[0].fac; for j in lo..xs[0].level() { f = mm(f, tinv(self.qs[j] as u64, self.t), self.t) }
        let np = xs.iter().map(|x| x.parts.len()).max().unwrap();
        // operands above `lo` are rescaled for free before switching; one already at `lo` with another factor is
        // scaled there (noise x k, k < t: rare, e.g. mixing a product result with a fresh input at the same level)
        let conv: Vec<std::borrow::Cow<LCt>> = xs.iter().map(|x| self.to_level_fac(x, lo, f).unwrap_or_else(|| {
            let k = mm(f, tinv(x.fac as u64, self.t), self.t); let k = if k > self.t / 2 { k as i64 - self.t as i64 } else { k as i64 };
            let mut d = self.mul_const(x, k); d.fac = f; std::borrow::Cow::Owned(d) })).collect();
        let parts = (0..np).step_by(2).fold(vec![vec![]; np], |mut acc, k0| {
            for j in 0..lo { let m = self.ms[j]; let r3 = (m.r2 as u128 * ((1u128 << 32) % m.q as u128) % m.q as u128) as u64;
                let (mut o0, mut o1) = (vec![0u64; N], vec![0u64; N]); let zero = vec![0u32; N];
                for (x, p) in conv.iter().zip(ps) { let a = x.parts.get(k0).map_or(&zero, |v| &v[j]); let b = x.parts.get(k0 + 1).map_or(&zero, |v| &v[j]); mac2(&mut o0, &mut o1, &p.limbs[j], a, b, m) }
                acc[k0].push(reduce_u64_c(&o0, m, r3)); if k0 + 1 < np { acc[k0 + 1].push(reduce_u64_c(&o1, m, r3)) } }
            acc });
        self.mod_switch(&LCt { parts, fac: f })
    }
    /// Relinearized product + switch, bringing both operands to the lower level first.
    pub fn mul_sw(&self, x: &LCt, y: &LCt, k: &Evk) -> LCt {
        let lo = x.level().min(y.level()); assert!(lo >= 2, "levels exhausted");
        let down = |v: &LCt| { let mut v = v.clone_ct(); while v.level() > lo { v = self.mod_switch(&v) } v };
        let (a, b) = (down(x), down(y)); self.relin_sw(&self.mul_raw(&a, &b), k)
    }
    /// Powers x^1..x^k by a balanced product tree (index i holds x^i; index 0 unused).
    fn powers(&self, x: &LCt, k: usize, ev: &Evk) -> Vec<LCt> {
        let mut pw: Vec<LCt> = vec![x.clone_ct(), x.clone_ct()];
        for i in 2..=k { let r = self.mul_sw(&pw[i / 2], &pw[i - i / 2], ev); pw.push(r) } pw
    }
    /// c0 + sum_i ks[i] * xs[i] with result factor 1 and one switch (when any term is present). Each operand is
    /// switched down to the lowest level first; its factor correction folds into its scalar.
    fn lin_comb(&self, xs: &[&LCt], ks: &[i64], c0: i64, fallback: &LCt) -> LCt { self.lin_comb_sw(xs, ks, c0, fallback, true) }
    /// lin_comb; with `switch` false the result stays at the operands' level (noise grows by log2(sum |k|) bits:
    /// only for small tables, e.g. one-hot function tables).
    pub fn lin_comb_sw(&self, xs: &[&LCt], ks: &[i64], c0: i64, fallback: &LCt, switch: bool) -> LCt {
        let used: Vec<usize> = (0..xs.len()).filter(|&i| ks[i].rem_euclid(self.t as i64) != 0).collect();
        let lo = used.iter().map(|&i| xs[i].level()).min().unwrap_or(fallback.level());
        if used.is_empty() { let mut z = fallback.clone_ct(); while z.level() > lo { z = self.mod_switch(&z) } let mut z = self.mul_const(&z, 0); z.fac = 1; return self.add_const(&z, c0) }
        // operands at several levels: combine level by level from the top, switching the partial sum down once per level
        // (scalars act before the switches, which divide their noise away)
        if used.iter().any(|&i| xs[i].level() != lo) {
            let hi = used.iter().map(|&i| xs[i].level()).max().unwrap(); let mut acc: Option<LCt> = None; let mut growth: i64 = 0;
            for l in (lo..=hi).rev() {
                let mut f = 1u32; for j in lo..l { f = mm(f, self.qs[j] % self.t, self.t) } // the factor at level l that becomes 1 at lo
                let ops: Vec<(&LCt, i64)> = used.iter().filter(|&&i| xs[i].level() == l).map(|&i| (xs[i], ctr(mm(ks[i].rem_euclid(self.t as i64) as u32, mm(f, tinv(xs[i].fac as u64, self.t), self.t), self.t), self.t))).collect();
                let mut g = if ops.is_empty() { None } else { Some(self.lin_raw(&ops, l, f)) };
                if l == lo { growth = ops.iter().map(|o| o.1.abs()).sum::<i64>() + acc.is_some() as i64 }
                if let Some(a) = acc.take() { g = Some(match g { Some(x) => self.add(&x, &a), None => a }) }
                let x = g.unwrap(); acc = Some(if l > lo { self.mod_switch(&x) } else { x });
            }
            let a = acc.unwrap();
            let a = if (switch && growth > 16 || growth > 1 << 12) && a.level() >= if a.parts.len() >= 3 { 3 } else { 2 } { self.mod_switch(&a) } else { a };
            return self.add_const(&a, c0);
        }
        // operands at level lo (switched down if needed); scalar per term = k_i / fac_i (target factor 1), centered
        use std::borrow::Cow;
        let sw: Vec<Cow<LCt>> = used.iter().map(|&i| { let mut v: Cow<LCt> = Cow::Borrowed(xs[i]); while v.level() > lo { v = Cow::Owned(self.mod_switch(&v)) } v }).collect();
        // operands sharing one message factor (e.g. the indicators of one computed one-hot value) keep it: scalars stay k
        let common = sw.iter().all(|v| v.fac == sw[0].fac); let tfac = if common { sw[0].fac } else { 1 };
        let ops: Vec<(Cow<LCt>, i64)> = sw.into_iter().zip(&used).map(|(v, &i)| { let kk = mm(ks[i].rem_euclid(self.t as i64) as u32, mm(tfac as u32, tinv(v.fac as u64, self.t), self.t), self.t); (v, ctr(kk, self.t)) }).collect();
        let refs: Vec<(&LCt, i64)> = ops.iter().map(|(v, k)| (v.as_ref(), *k)).collect();
        let a = self.lin_raw(&refs, lo, tfac);
        // the scalars grew the noise by log2(sum |k|) bits: switch unless asked not to, or the growth is tiny (<= 2^4)
        let growth: i64 = ops.iter().map(|o| o.1.abs()).sum();
        let a = if (switch && growth > 16 || growth > 1 << 12) && a.level() >= if a.parts.len() >= 3 { 3 } else { 2 } { self.mod_switch(&a) } else { a };
        self.add_const(&a, c0)
    }
    /// sum k_i x_i over operands all at level l, result factor `fac` (the scalars already include fac / fac_i)
    fn lin_raw(&self, ops: &[(&LCt, i64)], l: usize, fac: u32) -> LCt {
        let np = ops.iter().map(|o| o.0.parts.len()).max().unwrap();
        // small integer weights (sum |c| < 2^30): plain products y |c| < 2^47 summed exactly in u64, positive and negative
        // weights apart, one reduction at the end (no Montgomery product per term)
        let sabs: u64 = ops.iter().map(|o| o.1.unsigned_abs()).fold(0u64, |a, b| a.saturating_add(b));
        if sabs < 1 << 30 {
            #[cfg(target_arch = "x86_64")]
            if std::is_x86_feature_detected!("avx2") {
                // register-blocked: each 8-slot block sums every input in registers (signed weights, one accumulator)
                let limbs: Vec<Vec<Vec<u32>>> = pmap(l, |j| { let m = self.ms[j]; let off = ((1u64 << 61) / m.q as u64 + 1) * m.q as u64;
                    (0..np).map(|pi| { let (ys, cs): (Vec<&[u32]>, Vec<i64>) = ops.iter().filter(|o| o.1 != 0).filter_map(|o| o.0.parts.get(pi).map(|p| (&p[j][..], o.1))).unzip();
                        let mut acc = vec![0u64; N]; unsafe { lin_small_avx2(&mut acc, &ys, &cs, off) } reduce_u64(&acc, m) }).collect() });
                let mut parts: Vec<Vec<Vec<u32>>> = vec![vec![]; np];
                for l1 in limbs { for (pi, v) in l1.into_iter().enumerate() { parts[pi].push(v) } }
                return LCt { parts, fac };
            }
            let anyneg = ops.iter().any(|o| o.1 < 0);
            let limbs: Vec<Vec<Vec<u32>>> = pmap(l, |j| { let m = self.ms[j]; let q = m.q;
                (0..np).map(|pi| { let mut pos = vec![0u64; N]; let mut neg = if anyneg { vec![0u64; N] } else { vec![] };
                    const CH: usize = 512; // slot tiles: the accumulator tile stays in L1 across all terms
                    for t0 in (0..N).step_by(CH) { let t1 = t0 + CH;
                        for o in ops { if o.1 == 0 { continue } if let Some(p) = o.0.parts.get(pi) { let y = &p[j][t0..t1];
                            if o.1 > 0 { mac_small(&mut pos[t0..t1], y, o.1 as u64) } else { mac_small(&mut neg[t0..t1], y, o.1.unsigned_abs()) } } } }
                    let mut r = reduce_u64(&pos, m); if anyneg { let rn = reduce_u64(&neg, m); for (a, b) in r.iter_mut().zip(&rn) { *a = if *a >= *b { *a - *b } else { *a + q - *b } } } r }).collect() });
            let mut parts: Vec<Vec<Vec<u32>>> = vec![vec![]; np];
            for l1 in limbs { for (pi, v) in l1.into_iter().enumerate() { parts[pi].push(v) } }
            return LCt { parts, fac };
        }
        let limbs: Vec<Vec<Vec<u32>>> = pmap(l, |j| { let m = self.ms[j]; let rmod = ((1u64 << 32) % m.q as u64) as u32;
            let cs: Vec<u64> = ops.iter().map(|o| mm(o.1.rem_euclid(m.q as i64) as u32, rmod, m.q) as u64).collect();
            (0..np).map(|pi| { let mut acc = vec![0u64; N];
                for (o, &cr) in ops.iter().zip(&cs) { if let Some(p) = o.0.parts.get(pi) { mac_c(&mut acc, &p[j], cr, m) } }
                reduce_u64(&acc, m) }).collect() });
        let mut parts: Vec<Vec<Vec<u32>>> = vec![vec![]; np];
        for l1 in limbs { for (pi, v) in l1.into_iter().enumerate() { parts[pi].push(v) } }
        LCt { parts, fac }
    }
    /// Paterson-Stockmeyer split for degree d: baby step k (powers x..x^k) and m = ceil((d + 1) / k) blocks,
    /// minimizing relinearizations (k - 1) + (m - 2) + 1.
    fn ps_split(d: usize) -> (usize, usize) {
        (1..=d.max(1)).map(|k| (k, (d + 1).div_ceil(k))).min_by_key(|&(k, m)| (k - 1 + m.saturating_sub(2) + (m > 1) as usize, k)).unwrap()
    }
    /// Levels consumed by poly() for degree d (the result keeps at least one level for decryption).
    pub fn poly_depth(d: usize) -> usize {
        let lg = |v: usize| if v <= 1 { 0 } else { (usize::BITS - (v - 1).leading_zeros()) as usize };
        if d == 0 { return 0 } let (k, m) = Self::ps_split(d); let b = lg(k);
        if m == 1 { b + 1 } else { (b + 1).max(b + lg(m - 1)) + 1 }
    }
    /// sum_i c_i x^i over Z_t (coefficients mod t): Paterson-Stockmeyer with lazy relinearization.
    /// p = sum_j q_j(x) y^j with y = x^k and deg q_j < k: baby powers (k - 1 products), giant powers
    /// (m - 2 products), scalar combinations q_j (no products), and sum_j q_j y^j as ONE lazy-relin dot.
    pub fn poly(&self, x: &LCt, coeffs: &[i64], k: &Evk) -> LCt {
        let d = coeffs.iter().rposition(|&c| c.rem_euclid(self.t as i64) != 0).unwrap_or(0);
        if d == 0 { let mut z = self.mul_const(x, 0); z.fac = 1; return self.add_plain(&z, &vec![coeffs[0]; N]) }
        let (bk, m) = Self::ps_split(d); let prof = std::env::var_os("FHE_PROF").is_some(); let t0 = std::time::Instant::now();
        let pw = self.powers(x, bk, k); let t1 = std::time::Instant::now();
        let coef = |i: usize| coeffs.get(i).copied().unwrap_or(0);
        // q_j = sum_{i < bk} c_{j bk + i} x^i (for j = m - 1 this may include x^bk itself when bk * m > d ... it can't: i < bk)
        let q: Vec<LCt> = (0..m).map(|j| { let xs: Vec<&LCt> = (1..bk).map(|i| &pw[i]).chain(if m == 1 { Some(&pw[bk]) } else { None }).collect();
            let ks: Vec<i64> = (1..bk).map(|i| coef(j * bk + i)).chain(if m == 1 { Some(coef(bk)) } else { None }).collect();
            self.lin_comb(&xs, &ks, coef(j * bk), x) }).collect();
        if m == 1 { return q.into_iter().next().unwrap() } let t2 = std::time::Instant::now();
        // giant powers y^1..y^{m-1}, y = x^bk
        let gy = self.powers(&pw[bk], m - 1, k); let t3 = std::time::Instant::now();
        let terms: Vec<usize> = (1..m).filter(|&j| (0..bk).any(|i| coef(j * bk + i).rem_euclid(self.t as i64) != 0)).collect();
        let xs: Vec<&LCt> = terms.iter().map(|&j| &q[j]).collect(); let ys: Vec<&LCt> = terms.iter().map(|&j| &gy[j]).collect();
        let hi = self.dot(&xs, &ys, k); let t4 = std::time::Instant::now();
        let (a, b) = self.align(&hi, &q[0]); let r = self.add(&a, &b);
        if prof { let ms = |a: std::time::Instant, b: std::time::Instant| (b - a).as_secs_f64() * 1e3;
            eprintln!("poly d={d} k={bk} m={m} L={}: baby {:.1} ms, lin {:.1}, giant {:.1}, dot {:.1}, final {:.1}", x.level(), ms(t0, t1), ms(t1, t2), ms(t2, t3), ms(t3, t4), ms(t4, std::time::Instant::now())) }
        r
    }
    /// Coefficients (mod t, centered) of the polynomial of degree < len(values) with f(lo + i) = values[i].
    pub fn interpolate(lo: i64, values: &[i64], tt: u32) -> Vec<i64> {
        let n = values.len(); let t = tt as i64; let md = |v: i64| v.rem_euclid(t);
        let mut out = vec![0i64; n];
        for (i, &yi) in values.iter().enumerate() {
            let xi = lo + i as i64; let mut basis = vec![1i64]; let mut den = 1i64; // prod_{j != i} (X - xj) / (xi - xj)
            for j in 0..n { if j == i { continue } let xj = lo + j as i64; let mut nb = vec![0i64; basis.len() + 1];
                for (k, &b) in basis.iter().enumerate() { nb[k + 1] = md(nb[k + 1] + b); nb[k] = md(nb[k] - b * md(xj) % t); } basis = nb; den = md(den * md(xi - xj)); }
            let sc = md(md(yi) * tinv(den as u64, tt) as i64); for k in 0..n { out[k] = md(out[k] + basis[k] * sc % t) } }
        out.into_iter().map(|v| if v > t / 2 { v - t } else { v }).collect()
    }
    /// Lookup table: f(x) for x in [lo, lo + len(values)), via interpolation (depth ceil(log2(len - 1)) + 1).
    /// Outside that domain the result is unspecified (the interpolant's value).
    pub fn lut(&self, x: &LCt, lo: i64, values: &[i64], k: &Evk) -> LCt { self.poly(x, &Self::interpolate(lo, values, self.t), k) }
    /// x brought to `lvl` with message factor `fac`: scaled before being switched down (no extra noise);
    /// None if it is already at `lvl` with another factor (scaling there would multiply its noise).
    fn to_level_fac<'a>(&self, x: &'a LCt, lvl: usize, fac: u32) -> Option<std::borrow::Cow<'a, LCt>> {
        use std::borrow::Cow;
        if x.level() < lvl { return None }
        if x.level() == lvl { return if x.fac == fac { Some(Cow::Borrowed(x)) } else { None } }
        let mut f = x.fac; for j in lvl..x.level() { f = mm(f, tinv(self.qs[j] as u64, self.t), self.t) }
        let k = mm(fac, tinv(f as u64, self.t), self.t); let mut h = if k == 1 { self.mod_switch(x) } else { let mut v = self.mul_const(x, ctr(k, self.t)); v.fac = mm(x.fac, k, self.t); self.mod_switch(&v) };
        while h.level() > lvl { h = self.mod_switch(&h) } Some(Cow::Owned(h))
    }
    /// sum_i x_i y_i with ONE relinearization and one mod switch (lazy relin): the 3-part tensor products
    /// are summed first. Operands are brought to the lowest level among them; equal-level operands with a
    /// different factor are aligned with the short-pair method.
    pub fn dot(&self, xs: &[&LCt], ys: &[&LCt], k: &Evk) -> LCt {
        assert!(!xs.is_empty() && xs.len() == ys.len());
        let lo = xs.iter().chain(ys).map(|c| c.level()).min().unwrap(); assert!(lo >= 2, "levels exhausted");
        // target factors: those of the first operands once switched down to `lo`
        let tf = |c: &LCt| { let mut f = c.fac; for j in lo..c.level() { f = mm(f, tinv(self.qs[j] as u64, self.t), self.t) } f };
        // Every product must carry one factor F. Per pair, the operand that is above `lo` absorbs the correction
        // for free (scaled before switching); only if both sit at `lo` with the wrong factors is one scaled there.
        let fo = mm(tf(xs[0]), tf(ys[0]), self.t);
        use std::borrow::Cow;
        let pairs: Vec<(Cow<LCt>, Cow<LCt>)> = xs.iter().zip(ys).map(|(x, y)| {
            let (fxi, fyi) = (tf(x), tf(y));
            if let Some(a) = self.to_level_fac(x, lo, mm(fo, tinv(fyi as u64, self.t), self.t)) { return (a, self.to_level_fac(y, lo, fyi).unwrap()) }
            if let Some(b) = self.to_level_fac(y, lo, mm(fo, tinv(fxi as u64, self.t), self.t)) { return (self.to_level_fac(x, lo, fxi).unwrap(), b) }
            let a = self.to_level_fac(x, lo, fxi).unwrap(); let kk = mm(fo, tinv(mm(fxi, fyi, self.t) as u64, self.t), self.t);
            let mut a2 = self.mul_const(&a, ctr(kk, self.t)); a2.fac = mm(fxi, kk, self.t); (Cow::Owned(a2), self.to_level_fac(y, lo, fyi).unwrap()) }).collect();
        let parts: Vec<Vec<Vec<u32>>> = {
            let limbs: Vec<[Vec<u32>; 3]> = pmap(lo, |j| { let m = self.ms[j]; let (mut o0, mut o1, mut o2) = (vec![0u64; N], vec![0u64; N], vec![0u64; N]);
                for (a, b) in &pairs { let (a0, a1, b0, b1) = (&a.parts[0][j], &a.parts[1][j], &b.parts[0][j], &b.parts[1][j]);
                    mac2(&mut o0, &mut o1, a0, b0, b1, m); mac2(&mut o2, &mut o1, a1, b1, b0, m); }
                let r3 = (m.r2 as u128 * ((1u128 << 32) % m.q as u128) % m.q as u128) as u64; // R^3 mod q
                [reduce_u64_c(&o0, m, r3), reduce_u64_c(&o1, m, r3), reduce_u64_c(&o2, m, r3)] });
            let mut p = vec![vec![], vec![], vec![]]; for [a, b, c] in limbs { p[0].push(a); p[1].push(b); p[2].push(c) } p };
        debug_assert!(pairs.iter().all(|(a, b)| mm(a.fac, b.fac, self.t) == fo));
        self.relin_sw(&LCt { parts, fac: fo }, k)
    }
    /// delta = t * [t^-1 x]_d (centered), for x in [0, d) coefficients: delta = x mod d, delta = 0 mod t.
    /// Returns r with delta = t * r, |r| <= d / 2.
    /// x_raw = N * x (unnormalized inverse NTT output); N^-1 is folded into the constant.
    fn delta(&self, x: &[u32], dj: usize) -> Vec<i64> {
        let (md, d) = (self.ms[dj], self.modulus(dj)); let ti = inv(self.t as u64 * N as u64 % d as u64, d as u64) as u32;
        x.iter().map(|&v| { let mut r = md.mul(v, ti) as i64; if r > d as i64 / 2 { r -= d as i64 } r }).collect()
    }
    /// (acc - delta) / d per limb j < l, where acc has limbs 0..l plus the divisor's limb at index `dj`.
    fn div_round(&self, acc: &[Vec<u32>], l: usize, dj: usize) -> Vec<Vec<u32>> { self.div_round_add(acc, l, dj, None) }
    /// (acc - t r) / d per limb (+ addend), with one lift + NTT of r per limb and two products per coefficient.
    fn div_round_add(&self, acc: &[Vec<u32>], l: usize, dj: usize, add: Option<&[Vec<u32>]>) -> Vec<Vec<u32>> {
        let d = self.modulus(dj); let mut raw = acc[dj].clone(); self.plans[dj].inv(&mut raw); let r = self.delta(&raw, dj);
        pmap(l, |j| { let (m, q) = (self.ms[j], self.qs[j]); let dinv = inv(d as u64, q as u64) as u32; let tdinv = mm(self.t % q, dinv, q);
            let mut dl: Vec<u32> = r.iter().map(|&v| if v < 0 { (v + q as i64) as u32 } else { v as u32 }).collect(); // |r| <= d/2 < q
            self.plans[j].fwd(&mut dl);
            let _ = m; lincomb(add.map(|c| &c[j][..]), &acc[j], dinv, &dl, tdinv, q) })
    }
    /// Relinearize a 3-part ciphertext: c2 s^2 -> (c0', c1') via the evk (hybrid key switching through P).
    pub fn relin(&self, x: &LCt, k: &Evk) -> LCt {
        assert!(x.parts.len() == 3);
        let [p0, p1] = self.key_switch(&x.parts[2], k, Some(&x.parts[0]), Some(&x.parts[1]), false); LCt { parts: vec![p0, p1], fac: x.fac }
    }
    /// relin then mod_switch, merged: one basis conversion divides by P q_{l-1} (saves the separate switch's NTTs).
    pub fn relin_sw(&self, x: &LCt, k: &Evk) -> LCt {
        assert!(x.parts.len() == 3 && x.level() >= 2);
        let [p0, p1] = self.key_switch(&x.parts[2], k, Some(&x.parts[0]), Some(&x.parts[1]), true);
        LCt { parts: vec![p0, p1], fac: mm(x.fac, tinv(self.qs[x.level() - 1] as u64, self.t), self.t) }
    }
    /// Hybrid key switching of a polynomial d (NTT limbs, level l) under key k for s' -> s: returns (u0 + add0,
    /// u1 + add1) with u0 + u1 s = d s' + small noise.
    fn key_switch(&self, dpoly: &[Vec<u32>], k: &Evk, add0: Option<&[Vec<u32>]>, add1: Option<&[Vec<u32>]>, merge: bool) -> [Vec<Vec<u32>>; 2] {
        let (l, lv, al) = (dpoly.len(), self.levels(), self.pp.len());
        let idx: Vec<usize> = (0..l).chain(lv..lv + al).collect(); // moduli in use: q_0..q_{l-1}, then P's primes
        let mut acc: Vec<(Vec<u64>, Vec<u64>)> = idx.iter().map(|_| (vec![0u64; N], vec![0u64; N])).collect(); // sums of < 2q terms
        for g in 0..l.div_ceil(al) {
            let grp: Vec<usize> = (g * al..((g + 1) * al).min(l)).collect();
            // y_i = [c * N^-1 * Qhat_i^-1]_{q_i} from the unnormalized inverse NTT (N c); Qhat_i = prod of the other group primes
            let ys: Vec<Vec<u32>> = pmap(grp.len(), |gi| { let i = grp[gi]; let q = self.qs[i]; let m = self.ms[i];
                let qh = grp.iter().filter(|&&i2| i2 != i).fold(1u32, |a, &i2| mm(a, self.qs[i2] % q, q));
                let w = mm(inv(N as u64, q as u64) as u32, inv(qh as u64, q as u64) as u32, q);
                let _ = m; let mut d = dpoly[i].clone(); self.plans[i].inv(&mut d); scale_vec(&mut d, w, q); d });
            let body = |(a0, a1): &mut (Vec<u64>, Vec<u64>), j: usize| {
                let m = self.ms[j]; let mut scratch;
                let dn: &[u32] = if grp.contains(&j) { &dpoly[j] } else {
                    // d mod p_j = sum_i y_i * Qhat_i (mod p_j): exact integer up to a multiple of Q_g (cancels, see ksk)
                    let p = self.modulus(j); let mut a64 = vec![0u64; N];
                    for (t, &i) in grp.iter().enumerate() { let qh = grp.iter().filter(|&&i2| i2 != i).fold(1u32, |a, &i2| mm(a, self.qs[i2] % p, p));
                        let cr = mm(qh, ((1u64 << 32) % p as u64) as u32, p) as u64; // * R: mont below removes it
                        mac_c(&mut a64, &ys[t], cr, m) }
                    scratch = reduce_u64(&a64, m); self.plans[j].fwd(&mut scratch); &scratch };
                mac2(a0, a1, dn, &k.b[g][j], &k.a[g][j], m);
            };
            if par() { use rayon::prelude::*; acc.par_iter_mut().zip(idx.par_iter()).for_each(|(a, &j)| body(a, j)) } else { for (a, &j) in acc.iter_mut().zip(&idx) { body(a, j) } }
        }
        let (acc0, acc1): (Vec<Vec<u64>>, Vec<Vec<u64>>) = acc.into_iter().unzip();
        let red = |acc: Vec<Vec<u64>>| -> Vec<Vec<u32>> { pmap(acc.len(), |slot| reduce_u64(&acc[slot], self.ms[idx[slot]])) };
        let md = |acc, add| if merge { self.mod_down_pq(&red(acc), l, add) } else { self.mod_down_p(&red(acc), l, add) };
        let (o0, o1) = pjoin(|| md(acc0, add0), || md(acc1, add1));
        [o0, o1]
    }
    /// (x - t r) / P per ciphertext limb (+ addend), r = [t^-1 x]_P by basis conversion from P's primes: the
    /// conversion overflow v P only adds t v (a multiple of t: noise, not message). x: limbs [q_0..q_{l-1}, P's].
    fn mod_down_p(&self, x: &[Vec<u32>], l: usize, add: Option<&[Vec<u32>]>) -> Vec<Vec<u32>> {
        let (lv, al) = (self.levels(), self.pp.len());
        let rs: Vec<Vec<u32>> = pmap(al, |i| { let (j, p) = (lv + i, self.pp[i]); let m = self.ms[j];
            let ph = self.pp.iter().enumerate().filter(|&(i2, _)| i2 != i).fold(1u32, |a, (_, &p2)| mm(a, p2 % p, p));
            let w = mm(mm(inv(N as u64, p as u64) as u32, inv(self.t as u64 % p as u64, p as u64) as u32, p), inv(ph as u64, p as u64) as u32, p);
            let _ = m; let mut d = x[l + i].clone(); self.plans[j].inv(&mut d); scale_vec(&mut d, w, p); d });
        pmap(l, |j| { let (m, q) = (self.ms[j], self.qs[j]);
            let mut a64 = vec![0u64; N];
            for i in 0..al { let ph = self.pp.iter().enumerate().filter(|&(i2, _)| i2 != i).fold(1u32, |a, (_, &p2)| mm(a, p2 % q, q));
                let cr = mm(ph, ((1u64 << 32) % q as u64) as u32, q) as u64; mac_c(&mut a64, &rs[i], cr, m) }
            let mut rt = reduce_u64(&a64, m); self.plans[j].fwd(&mut rt);
            let pinv = inv(self.pp.iter().fold(1u32, |a, &p| mm(a, p % q, q)) as u64, q as u64) as u32; let tpinv = mm(self.t % q, pinv, q);
            lincomb(add.map(|c| &c[j][..]), &x[j], pinv, &rt, tpinv, q) })
    }
    /// (P add + x - t r) / (P q_{l-1}) on limbs 0..l-2: key-switch output x (limbs [q_0..q_{l-1}, P's]) plus the
    /// ciphertext part `add`, divided by P and switched down one level in one step. r = [t^-1 y]_D by basis
    /// conversion from D = {q_{l-1}} + P's primes; the conversion overflow adds t v (noise).
    fn mod_down_pq(&self, x: &[Vec<u32>], l: usize, add: Option<&[Vec<u32>]>) -> Vec<Vec<u32>> {
        let (lv, al) = (self.levels(), self.pp.len());
        let pmod = |q: u32| self.pp.iter().fold(1u32, |a, &p| mm(a, p % q, q));
        // y on q limbs: x + P add (NTT domain); on P limbs y = x (P add = 0 there)
        let yq = |j: usize| -> Vec<u32> { match add { None => x[j].clone(), Some(c) => { let q = self.qs[j]; let pm = pmod(q);
            lincomb(Some(&x[j]), &c[j], pm, &vec![0u32; N], 0, q) } } };
        let drop: Vec<(usize, usize)> = std::iter::once((l - 1, l - 1)).chain((0..al).map(|i| (lv + i, l + i))).collect(); // (modulus index, slot in x)
        let dm: Vec<u32> = drop.iter().map(|&(mi, _)| self.modulus(mi)).collect();
        let rs: Vec<Vec<u32>> = pmap(drop.len(), |a| { let (mi, slot) = drop[a]; let d = dm[a];
            let dh = dm.iter().enumerate().filter(|&(b, _)| b != a).fold(1u32, |acc, (_, &d2)| mm(acc, d2 % d, d));
            let w = mm(mm(inv(N as u64, d as u64) as u32, inv(self.t as u64 % d as u64, d as u64) as u32, d), inv(dh as u64, d as u64) as u32, d);
            let mut v = if slot == l - 1 { yq(l - 1) } else { x[slot].clone() }; self.plans[mi].inv(&mut v); scale_vec(&mut v, w, d); v });
        // centered conversion: r = sum r_d D/d - v D with v = round(sum r_d / d), so |r| <= D/2 (+ rare f64 slack).
        // Without it the rounding term t r / D carries a bias up to t (alpha + 1): fine before a later switch, too
        // large when this division is the last one.
        let finv: Vec<f64> = dm.iter().map(|&d| 1.0 / d as f64).collect();
        let vr: Vec<u32> = (0..N).map(|i| { let f: f64 = rs.iter().zip(&finv).map(|(r, fi)| r[i] as f64 * fi).sum(); f.round() as u32 }).collect();
        pmap(l - 1, |j| { let (m, q) = (self.ms[j], self.qs[j]);
            let mut a64 = vec![0u64; N];
            for a in 0..drop.len() { let dh = dm.iter().enumerate().filter(|&(b, _)| b != a).fold(1u32, |acc, (_, &d2)| mm(acc, d2 % q, q));
                let cr = mm(dh, ((1u64 << 32) % q as u64) as u32, q) as u64; mac_c(&mut a64, &rs[a], cr, m) }
            let dq = dm.iter().fold(1u32, |acc, &d| mm(acc, d % q, q)); let crv = mm((q - dq) % q, ((1u64 << 32) % q as u64) as u32, q) as u64;
            mac_c(&mut a64, &vr, crv, m);
            let mut rt = reduce_u64(&a64, m); self.plans[j].fwd(&mut rt);
            let dinv = inv(dm.iter().fold(1u32, |acc, &d| mm(acc, d % q, q)) as u64, q as u64) as u32; let tdinv = mm(self.t % q, dinv, q);
            lincomb(None, &yq(j), dinv, &rt, tdinv, q) })
    }
    /// Slot permutation of the automorphism X -> X^g on NTT form at modulus index j (cached; public).
    fn aut_perm(&self, g: usize, j: usize) -> std::sync::Arc<Vec<u32>> {
        if let Some(p) = self.perms.lock().unwrap().get(&(g, j)) { return p.clone() }
        // NTT of the monomial X lists the evaluation points psi^{e_i} (distinct); X^g lists psi^{g e_i}, so
        // matching them gives the slot map of a(X) -> a(X^g) for every a.
        let mut a = vec![0i64; N]; a[1] = 1; let fa = self.ntt_of(&a, j); let fb = self.ntt_of(&aut_coeffs(&a, g), j);
        let pos: std::collections::HashMap<u32, u32> = fa.iter().enumerate().map(|(i, &v)| (v, i as u32)).collect();
        assert!(pos.len() == N);
        let pm: Vec<u32> = fb.iter().map(|v| pos[v]).collect(); // fb[i] = fa[pm[i]]
        let pm = std::sync::Arc::new(pm); self.perms.lock().unwrap().insert((g, j), pm.clone()); pm
    }
    /// Apply X -> X^g to every part (NTT form: a permutation per limb). The ciphertext then decrypts under s(X^g).
    fn aut(&self, x: &LCt, g: usize) -> Vec<Vec<Vec<u32>>> {
        x.parts.iter().map(|p| p.iter().enumerate().map(|(j, limb)| { let pm = self.aut_perm(g, j); pm.iter().map(|&k| limb[k as usize]).collect() }).collect()).collect()
    }
    /// Galois key for g: switches s(X^g) -> s.
    pub fn galois_key(&mut self, g: usize) -> Evk {
        assert!(g % 2 == 1 && g < 2 * N && !self.keyless);
        let sc: Vec<i64> = self.sk.iter().map(|&x| x as i64).collect(); let sg = aut_coeffs(&sc, g);
        let tgt: Vec<Vec<u32>> = (0..self.levels()).map(|j| self.ntt_of(&sg, j)).collect(); self.ksk(&tgt)
    }
    /// The Galois elements sum_slots needs: 3^(2^i) mod 2N for i < log2(N) - 1, then 2N - 1.
    pub fn sum_elements() -> Vec<usize> { let mut v = vec![]; let mut g = 3usize; for _ in 0..(N.trailing_zeros() - 1) { v.push(g); g = g * g % (2 * N) } v.push(2 * N - 1); v }
    pub fn galois_keys(&mut self) -> GKeys { GKeys { keys: Self::sum_elements().into_iter().map(|g| (g, self.galois_key(g))).collect() } }
    /// Automorphism x(X) -> x(X^g) (permutes the slots), key-switched back to s.
    pub fn rotate(&self, x: &LCt, g: usize, k: &Evk) -> LCt {
        assert!(x.parts.len() == 2);
        let a = self.aut(x, g); let [p0, p1] = self.key_switch(&a[1], k, Some(&a[0]), None, false); LCt { parts: vec![p0, p1], fac: x.fac }
    }
    /// Many rotations of one ciphertext with the key-switching decomposition done once (hoisting): the automorphism
    /// permutes NTT slots modulus by modulus, so it commutes with the digit split and the basis extension, and only
    /// the key products and the mod-down are paid per rotation. With `switch`, the mod-down also drops the last limb
    /// (P q_last in one step): the outputs are at level - 1 with the factor times q_last^-1.
    pub fn rotate_hoisted(&self, x: &LCt, rots: &[(usize, &Evk)], switch: bool) -> Vec<LCt> {
        assert!(x.parts.len() == 2 && (!switch || x.level() >= 2));
        // with the switch, x is first scaled by the dropped prime mod t, so the outputs keep x's factor (the switch
        // divides the scaled noise away)
        let xs; let x = if switch { xs = self.mul_const(x, ctr((self.qs[x.level() - 1] as u64 % self.t as u64) as u32, self.t)); &xs } else { x };
        let d = &x.parts[1]; let (l, lv, al) = (d.len(), self.levels(), self.pp.len());
        let idx: Vec<usize> = (0..l).chain(lv..lv + al).collect();
        // dn[g][slot]: digit g of d in NTT form at modulus idx[slot]
        let dn: Vec<Vec<Vec<u32>>> = (0..l.div_ceil(al)).map(|g| {
            let grp: Vec<usize> = (g * al..((g + 1) * al).min(l)).collect();
            let ys: Vec<Vec<u32>> = pmap(grp.len(), |gi| { let i = grp[gi]; let q = self.qs[i];
                let qh = grp.iter().filter(|&&i2| i2 != i).fold(1u32, |a, &i2| mm(a, self.qs[i2] % q, q));
                let w = mm(inv(N as u64, q as u64) as u32, inv(qh as u64, q as u64) as u32, q);
                let mut v = d[i].clone(); self.plans[i].inv(&mut v); scale_vec(&mut v, w, q); v });
            pmap(idx.len(), |slot| { let j = idx[slot]; if grp.contains(&j) { return d[j].clone() }
                let m = self.ms[j]; let p = self.modulus(j); let mut a64 = vec![0u64; N];
                for (t, &i) in grp.iter().enumerate() { let qh = grp.iter().filter(|&&i2| i2 != i).fold(1u32, |a, &i2| mm(a, self.qs[i2] % p, p));
                    let cr = mm(qh, ((1u64 << 32) % p as u64) as u32, p) as u64; mac_c(&mut a64, &ys[t], cr, m) }
                let mut r = reduce_u64(&a64, m); self.plans[j].fwd(&mut r); r }) }).collect();
        let fac = x.fac;
        rots.iter().map(|&(g, k)| {
            let perms: Vec<std::sync::Arc<Vec<u32>>> = idx.iter().map(|&j| self.aut_perm(g, j)).collect();
            let acc: Vec<(Vec<u64>, Vec<u64>)> = pmap(idx.len(), |slot| { let j = idx[slot]; let m = self.ms[j]; let pm = &perms[slot];
                let (mut a0, mut a1) = (vec![0u64; N], vec![0u64; N]);
                for (g2, dg) in dn.iter().enumerate() { let v: Vec<u32> = pm.iter().map(|&z| dg[slot][z as usize]).collect(); mac2(&mut a0, &mut a1, &v, &k.b[g2][j], &k.a[g2][j], m) }
                (a0, a1) });
            let (acc0, acc1): (Vec<Vec<u64>>, Vec<Vec<u64>>) = acc.into_iter().unzip();
            let red = |acc: Vec<Vec<u64>>| -> Vec<Vec<u32>> { pmap(acc.len(), |slot| reduce_u64(&acc[slot], self.ms[idx[slot]])) };
            let a0: Vec<Vec<u32>> = (0..l).map(|j| { let pm = self.aut_perm(g, j); pm.iter().map(|&z| x.parts[0][j][z as usize]).collect() }).collect();
            let md = |acc, add| if switch { self.mod_down_pq(&red(acc), l, add) } else { self.mod_down_p(&red(acc), l, add) };
            let (o0, o1) = pjoin(|| md(acc0, Some(&a0[..])), || md(acc1, None));
            LCt { parts: vec![o0, o1], fac }
        }).collect()
    }
    /// Every slot := the sum of all slots (log2(N) key switches; independent of the slot order because the
    /// Galois group acts transitively on the slots). No level is used.
    pub fn sum_slots(&self, x: &LCt, gk: &GKeys) -> LCt {
        let mut acc = x.clone_ct(); for (g, k) in &gk.keys { let r = self.rotate(&acc, *g, k); acc = self.add(&acc, &r) } acc
    }
    /// Drop the last limb (divide by q_{l-1} with the BGV correction). Message factor *= q^-1 mod t.
    pub fn mod_switch(&self, x: &LCt) -> LCt {
        let l = x.level(); assert!(l >= 2);
        // a 3+-part ciphertext switched into one 31-bit limb carries rounding noise ~ t r s^2: too large (note 13)
        assert!(x.parts.len() < 3 || l >= 3, "cannot switch a 3-part ciphertext to the last level"); let qk = self.qs[l - 1];
        let parts = pmap(x.parts.len(), |i| self.div_round(&x.parts[i], l - 1, l - 1));
        LCt { parts, fac: mm(x.fac, tinv(qk as u64, self.t), self.t) }
    }
    pub fn mul(&self, x: &LCt, y: &LCt, k: &Evk) -> LCt { self.relin(&self.mul_raw(x, y), k) }
    /// Relin-free product of any part counts (schoolbook; degree adds). No evaluation key needed: noise is
    /// managed by mod_switch alone, and the key holder decrypts with powers of s.
    pub fn mul_any(&self, x: &LCt, y: &LCt) -> LCt {
        assert!(x.level() == y.level()); let (da, db) = (x.parts.len(), y.parts.len()); let dout = da + db - 1; assert!(dout <= MAXP);
        let parts = (0..dout).map(|k| (0..x.level()).map(|j| { let m = self.ms[j];
            let mut acc = vec![0u64; N]; let mut cnt = 0;
            for i in 0..da { if k < i || k - i >= db { continue } let (u, v) = (&x.parts[i][j], &y.parts[k - i][j]);
                for t in 0..N { acc[t] += m.mont(u[t] as u64 * v[t] as u64) } cnt += 1;
                if cnt % 8 == 0 { for z in acc.iter_mut() { *z = m.red(m.red(*z % (m.q as u64 * 4))) } } } // keep the sum < q 2^32
            // acc = sum of x y R^-1 terms: multiply by R^2 then reduce (mont(mont(z) R^2) = z R^-1 ... exact z: see below)
            acc.iter().map(|&z| { let z = z % m.q as u64; m.red(m.mont(z * m.r2)) as u32 }).collect() }).collect()).collect();
        LCt { parts, fac: mm(x.fac, y.fac, self.t) }
    }
}


// ---------------- AVX2 kernels for the relinearization hot loops (scalar fallbacks are exact equivalents) ----------------
/// o0 += mont(d * b), o1 += mont(d * a) (u64 accumulators; each term < 2q).
fn mac2(o0: &mut [u64], o1: &mut [u64], d: &[u32], b: &[u32], a: &[u32], m: M) {
    let n = d.len(); let mut i = 0;
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx2") { i = unsafe { mac2_avx2(o0, o1, d, b, a, m) } }
    while i < n { o0[i] += m.mont(d[i] as u64 * b[i] as u64); o1[i] += m.mont(d[i] as u64 * a[i] as u64); i += 1 }
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn mac2_avx2(o0: &mut [u64], o1: &mut [u64], d: &[u32], b: &[u32], a: &[u32], m: M) -> usize {
    use std::arch::x86_64::*;
    let (qv, qnv) = (_mm256_set1_epi64x(m.q as i64), _mm256_set1_epi64x(m.qn as i64)); let n = d.len(); let mut i = 0;
    macro_rules! ld32 { ($p:expr) => { _mm256_cvtepu32_epi64(_mm_loadu_si128($p.as_ptr().add(i) as *const __m128i)) } }
    macro_rules! mont { ($x:expr, $y:expr) => {{ let p = _mm256_mul_epu32($x, $y); let k = _mm256_mul_epu32(p, qnv); _mm256_srli_epi64(_mm256_add_epi64(p, _mm256_mul_epu32(k, qv)), 32) }} }
    while i + 4 <= n {
        let (dv, bv, av) = (ld32!(d), ld32!(b), ld32!(a));
        let p0 = o0.as_mut_ptr().add(i) as *mut __m256i; let p1 = o1.as_mut_ptr().add(i) as *mut __m256i;
        _mm256_storeu_si256(p0, _mm256_add_epi64(_mm256_loadu_si256(p0), mont!(dv, bv)));
        _mm256_storeu_si256(p1, _mm256_add_epi64(_mm256_loadu_si256(p1), mont!(dv, av)));
        i += 4;
    }
    i
}

/// acc += y * c exactly (c < 2^32; the caller keeps the sum below 2^64).
/// acc[i] = off + sum_k c_k y_k[i] (signed small weights, |sum| < 2^61, off a multiple of q that keeps it positive):
/// each block of 8 slots is summed over all inputs in registers, so only the inputs stream from memory.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn lin_small_avx2(acc: &mut [u64], ys: &[&[u32]], cs: &[i64], off: u64) {
    use std::arch::x86_64::*;
    let n = acc.len(); let ov = _mm256_set1_epi64x(off as i64); let cv: Vec<__m256i> = cs.iter().map(|&c| _mm256_set1_epi64x(c)).collect();
    let mut i = 0; const PF: usize = 256;
    while i + 8 <= n {
        let (mut a0, mut a1) = (ov, ov);
        let pf = i & 15 == 0 && i + PF < n; // one prefetch per 64-byte line per input, PF slots ahead (many streams: the
                                            // hardware prefetcher tracks only a few dozen)
        for (y, c) in ys.iter().zip(&cv) { if pf { _mm_prefetch(y.as_ptr().add(i + PF) as *const i8, _MM_HINT_T0) }
            let y8 = _mm256_loadu_si256(y.as_ptr().add(i) as *const __m256i);
            a0 = _mm256_add_epi64(a0, _mm256_mul_epi32(_mm256_cvtepu32_epi64(_mm256_castsi256_si128(y8)), *c));
            a1 = _mm256_add_epi64(a1, _mm256_mul_epi32(_mm256_cvtepu32_epi64(_mm256_extracti128_si256(y8, 1)), *c)); }
        _mm256_storeu_si256(acc.as_mut_ptr().add(i) as *mut __m256i, a0); _mm256_storeu_si256(acc.as_mut_ptr().add(i + 4) as *mut __m256i, a1); i += 8;
    }
    while i < n { let mut v = off as i64; for (y, &c) in ys.iter().zip(cs) { v += y[i] as i64 * c } acc[i] = v as u64; i += 1 }
}
fn mac_small(acc: &mut [u64], y: &[u32], c: u64) {
    let n = y.len(); let mut i = 0;
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx2") { i = unsafe { mac_small_avx2(acc, y, c) } }
    while i < n { acc[i] += y[i] as u64 * c; i += 1 }
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn mac_small_avx2(acc: &mut [u64], y: &[u32], c: u64) -> usize {
    use std::arch::x86_64::*;
    let cv = _mm256_set1_epi64x(c as i64); let n = y.len(); let mut i = 0;
    while i + 8 <= n {
        let y8 = _mm256_loadu_si256(y.as_ptr().add(i) as *const __m256i);
        let lo = _mm256_cvtepu32_epi64(_mm256_castsi256_si128(y8)); let hi = _mm256_cvtepu32_epi64(_mm256_extracti128_si256(y8, 1));
        let a0 = acc.as_mut_ptr().add(i) as *mut __m256i; let a1 = acc.as_mut_ptr().add(i + 4) as *mut __m256i;
        _mm256_storeu_si256(a0, _mm256_add_epi64(_mm256_loadu_si256(a0), _mm256_mul_epu32(lo, cv)));
        _mm256_storeu_si256(a1, _mm256_add_epi64(_mm256_loadu_si256(a1), _mm256_mul_epu32(hi, cv))); i += 8;
    }
    i
}
/// acc += mont(y * c) for a broadcast constant c < q (u64 accumulators; each term < 2q).
fn mac_c(acc: &mut [u64], y: &[u32], c: u64, m: M) {
    let n = y.len(); let mut i = 0;
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx2") { i = unsafe { mac_c_avx2(acc, y, c, m) } }
    while i < n { acc[i] += m.mont(y[i] as u64 * c); i += 1 }
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn mac_c_avx2(acc: &mut [u64], y: &[u32], c: u64, m: M) -> usize {
    use std::arch::x86_64::*;
    let (qv, qnv, cv) = (_mm256_set1_epi64x(m.q as i64), _mm256_set1_epi64x(m.qn as i64), _mm256_set1_epi64x(c as i64)); let n = y.len(); let mut i = 0;
    while i + 4 <= n {
        let yv = _mm256_cvtepu32_epi64(_mm_loadu_si128(y.as_ptr().add(i) as *const __m128i));
        let p = _mm256_mul_epu32(yv, cv); let k = _mm256_mul_epu32(p, qnv); let r = _mm256_srli_epi64(_mm256_add_epi64(p, _mm256_mul_epu32(k, qv)), 32);
        let a = acc.as_mut_ptr().add(i) as *mut __m256i; _mm256_storeu_si256(a, _mm256_add_epi64(_mm256_loadu_si256(a), r)); i += 4;
    }
    i
}
/// v := v * w mod q in place (Shoup; inputs < 2^32, outputs in [0, q)).
fn scale_vec(v: &mut [u32], w: u32, q: u32) {
    let sh = (((w as u64) << 32) / q as u64) as u32; let n = v.len(); let mut i = 0;
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx2") { i = unsafe { scale_vec_avx2(v, w, sh, q) } }
    while i < n { let x = v[i] as u64; let r = x * w as u64 - ((x * sh as u64) >> 32) * q as u64; v[i] = (if r >= q as u64 { r - q as u64 } else { r }) as u32; i += 1 }
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn scale_vec_avx2(v: &mut [u32], w: u32, sh: u32, q: u32) -> usize {
    use std::arch::x86_64::*;
    let (qv, wv, sv) = (_mm256_set1_epi32(q as i32), _mm256_set1_epi32(w as i32), _mm256_set1_epi32(sh as i32)); let n = v.len(); let mut i = 0;
    while i + 8 <= n {
        let p = v.as_mut_ptr().add(i) as *mut __m256i; let x = _mm256_loadu_si256(p);
        let he = _mm256_srli_epi64(_mm256_mul_epu32(x, sv), 32); let ho = _mm256_mul_epu32(_mm256_srli_epi64(x, 32), sv);
        let hi = _mm256_blend_epi32(he, ho, 0b1010_1010); let r = _mm256_sub_epi32(_mm256_mullo_epi32(x, wv), _mm256_mullo_epi32(hi, qv));
        _mm256_storeu_si256(p, _mm256_min_epu32(r, _mm256_sub_epi32(r, qv))); i += 8;
    }
    i
}
/// out = acc mod q for acc < q 2^32 (two Montgomery steps: mont(mont(z) R^2) = z).
fn reduce_u64(acc: &[u64], m: M) -> Vec<u32> { reduce_u64_c(acc, m, m.r2) }
/// out = acc R^-2 c mod q (c = R^2: plain reduction; c = R^3: also undo one Montgomery factor).
fn reduce_u64_c(acc: &[u64], m: M, c: u64) -> Vec<u32> {
    let n = acc.len(); let mut o: Vec<u32> = Vec::with_capacity(n); let p = o.as_mut_ptr(); let mut i = 0;
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx2") { i = unsafe { reduce_u64_avx2(acc, m, c, p) } }
    unsafe { while i < n { p.add(i).write(m.red(m.mont(m.red(m.mont(acc[i])) * c)) as u32); i += 1 } o.set_len(n) } o
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn reduce_u64_avx2(acc: &[u64], m: M, c: u64, out: *mut u32) -> usize {
    use std::arch::x86_64::*;
    let (qv, qnv, r2v) = (_mm256_set1_epi64x(m.q as i64), _mm256_set1_epi64x(m.qn as i64), _mm256_set1_epi64x(c as i64));
    macro_rules! red { ($s:expr) => {{ let s = $s; _mm256_sub_epi64(s, _mm256_andnot_si256(_mm256_cmpgt_epi64(qv, s), qv)) }} }
    // mont of a full 64-bit x: k = lo32(x) * qn; (x + k q) >> 32 (x < q 2^32 so no overflow: x + kq < 2^64)
    macro_rules! mont64 { ($x:expr) => {{ let x = $x; let k = _mm256_mul_epu32(x, qnv); _mm256_srli_epi64(_mm256_add_epi64(x, _mm256_mul_epu32(k, qv)), 32) }} }
    let pick = _mm256_setr_epi32(0, 2, 4, 6, 0, 2, 4, 6);
    let n = acc.len(); let mut i = 0;
    while i + 4 <= n {
        let x = _mm256_loadu_si256(acc.as_ptr().add(i) as *const __m256i);
        let y = red!(mont64!(x)); let z = red!(mont64!(_mm256_mul_epu32(y, r2v)));
        _mm_storeu_si128(out.add(i) as *mut __m128i, _mm256_castsi256_si128(_mm256_permutevar8x32_epi32(z, pick)));
        i += 4;
    }
    i
}
/// out = (c + a w1 - e w2) mod q with Shoup constants (w < q, sh = floor(w 2^32 / q)); c optional.
fn lincomb(c: Option<&[u32]>, a: &[u32], w1: u32, e: &[u32], w2: u32, q: u32) -> Vec<u32> {
    let n = a.len(); let sh1 = (((w1 as u64) << 32) / q as u64) as u32; let sh2 = (((w2 as u64) << 32) / q as u64) as u32;
    let mut o: Vec<u32> = Vec::with_capacity(n); let p = o.as_mut_ptr(); let mut i = 0;
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx2") { i = unsafe { lincomb_avx2(c, a, w1, sh1, e, w2, sh2, q, p) } }
    let shoup = |x: u32, w: u32, sh: u32| { let x = x as u64; let r = x * w as u64 - ((x * sh as u64) >> 32) * q as u64; (if r >= q as u64 { r - q as u64 } else { r }) as u32 };
    unsafe { while i < n { let v = sb(shoup(a[i], w1, sh1), shoup(e[i], w2, sh2), q); p.add(i).write(match c { Some(c) => ad(c[i], v, q), None => v }); i += 1 } o.set_len(n) } o
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn lincomb_avx2(c: Option<&[u32]>, a: &[u32], w1: u32, sh1: u32, e: &[u32], w2: u32, sh2: u32, q: u32, out: *mut u32) -> usize {
    use std::arch::x86_64::*;
    let qv = _mm256_set1_epi32(q as i32);
    macro_rules! red { ($x:expr) => {{ let x = $x; _mm256_min_epu32(x, _mm256_sub_epi32(x, qv)) }} }
    macro_rules! shoup { ($x:expr, $w:expr, $sh:expr) => {{ let (x, w, sh) = ($x, $w, $sh);
        let he = _mm256_srli_epi64(_mm256_mul_epu32(x, sh), 32); let ho = _mm256_mul_epu32(_mm256_srli_epi64(x, 32), sh);
        let hi = _mm256_blend_epi32(he, ho, 0b1010_1010);
        red!(_mm256_sub_epi32(_mm256_mullo_epi32(x, w), _mm256_mullo_epi32(hi, qv))) }} }
    let (w1v, s1v, w2v, s2v) = (_mm256_set1_epi32(w1 as i32), _mm256_set1_epi32(sh1 as i32), _mm256_set1_epi32(w2 as i32), _mm256_set1_epi32(sh2 as i32));
    let n = a.len(); let mut i = 0;
    while i + 8 <= n {
        let x = shoup!(_mm256_loadu_si256(a.as_ptr().add(i) as *const __m256i), w1v, s1v);
        let y = shoup!(_mm256_loadu_si256(e.as_ptr().add(i) as *const __m256i), w2v, s2v);
        let d = _mm256_sub_epi32(x, y); let mut v = _mm256_min_epu32(d, _mm256_add_epi32(d, qv)); // (x - y) mod q
        if let Some(c) = c { v = red!(_mm256_add_epi32(v, _mm256_loadu_si256(c.as_ptr().add(i) as *const __m256i))) }
        _mm256_storeu_si256(out.add(i) as *mut __m256i, v); i += 8;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;
    fn c(x: i128) -> i64 { let t = T as i128; let r = x.rem_euclid(t); (if r > t / 2 { r - t } else { r }) as i64 }
    #[test] fn kernels_match_scalar() {
        let k = LCtx::new(2); let mut rng = Rng::new();
        for j in 0..2 { let m = k.ms[j]; let q = m.q;
            for &n in &[3usize, 8, 13, 1000] {
                let v = |rng: &mut Rng| -> Vec<u32> { (0..n).map(|_| rng.below(q)).collect() }; let (d, b, a, c, e) = (v(&mut rng), v(&mut rng), v(&mut rng), v(&mut rng), v(&mut rng));
                let (mut o0, mut o1) = (vec![5u64; n], vec![7u64; n]); mac2(&mut o0, &mut o1, &d, &b, &a, m);
                for i in 0..n { assert_eq!(o0[i], 5 + m.mont(d[i] as u64 * b[i] as u64)); assert_eq!(o1[i], 7 + m.mont(d[i] as u64 * a[i] as u64)); }
                let acc: Vec<u64> = (0..n).map(|i| o0[i] * 3 + i as u64).collect(); let r = reduce_u64(&acc, m);
                for i in 0..n { assert_eq!(r[i] as u64, acc[i] % q as u64) }
                let (w1, w2) = (rng.below(q), rng.below(q));
                let mut a2 = vec![9u64; n]; mac_c(&mut a2, &d, b[0] as u64, m); for i in 0..n { assert_eq!(a2[i], 9 + m.mont(d[i] as u64 * b[0] as u64)) }
                let mut sv: Vec<u32> = d.iter().map(|&z| z.wrapping_mul(3)).collect(); let orig = sv.clone(); scale_vec(&mut sv, b[1], q);
                for i in 0..n { assert_eq!(sv[i] as u64, orig[i] as u64 * b[1] as u64 % q as u64) }
                for cc in [None, Some(&c[..])] { let r = lincomb(cc, &a, w1, &e, w2, q);
                    for i in 0..n { let want = ((cc.map_or(0, |c| c[i] as u64) + a[i] as u64 * w1 as u64 % q as u64 + q as u64 - e[i] as u64 * w2 as u64 % q as u64) % q as u64) as u32; assert_eq!(r[i], want) } }
            } }
    }
    #[test] fn serialize_keys_and_align() {
        if T > 1 << 20 { return }
        let mut k = LCtx::new(4); let srv = LCtx::public(4); let ev = Evk::from_bytes(&k.evk().to_bytes(), &srv).unwrap();
        let m: Vec<i64> = (0..N as i64).map(|i| i % 9 - 4).collect(); let x = LCt::from_bytes(&k.encrypt(&m).to_bytes(), &srv).unwrap();
        let x2 = srv.mod_switch(&srv.mul(&x, &x, &ev)); // server side, no secret
        let (a, b) = srv.align(&x2, &x); let s = srv.add(&a, &b); // x^2 + x, different levels and factors
        let k2 = LCtx::import_key(&k.export_key()).unwrap();
        { let gk = GKeys::from_bytes(&k.galois_keys().to_bytes(), &srv).unwrap(); let t = srv.sum_slots(&x, &gk); assert_eq!(k.decrypt(&t)[0], c(m.iter().map(|&v| v as i128).sum())); }
        assert_eq!(k2.decrypt(&LCt::from_bytes(&s.to_bytes(), &k2).unwrap()), m.iter().map(|&v| c(v as i128 * v as i128 + v as i128)).collect::<Vec<_>>());
        assert!(LCt::from_bytes(&s.to_bytes()[..100], &k).is_none()); let mut bad = s.to_bytes(); bad[20..24].fill(0); assert!(LCt::from_bytes(&bad, &k).is_none());
    }
    #[test] fn align_low_noise() {
        if T > 1 << 20 { return }
        let mut k = LCtx::new(6); let ev = k.evk(); let m: Vec<i64> = (0..N as i64).map(|i| i % 7 - 3).collect(); let x = k.encrypt(&m);
        let mut p = x.clone_ct(); for _ in 0..4 { p = k.mod_switch(&k.mul(&p, &p, &ev)) } // x^16, level 2
        let x2 = k.mod_switch(&k.mul(&x, &x, &ev)); // level 5
        let p1 = { let (a, b) = k.align(&p, &x); k.mod_switch(&k.mul(&a, &b, &ev)) }; // x^17, level 1
        let (a, b) = k.align(&p1, &x2); assert_eq!((a.level(), a.fac), (b.level(), b.fac));
        assert_eq!(k.decrypt(&k.add(&a, &b)), m.iter().map(|&v| c((v as i128).pow(17) + v as i128 * v as i128)).collect::<Vec<_>>());
        // same level, different factors: short pair
        let y = k.mod_switch(&x); let y2 = k.mod_switch(&k.mul(&x, &x, &ev)); let y2 = k.mod_switch(&y2); let y = k.mod_switch(&y);
        let mut z = k.mul_const(&y, 1); z.fac = mm(y.fac, 12345, T); z = k.mul_const(&z, 12345); // same message, other factor... (x * 12345 / 12345)
        let (a, b) = k.align(&y2, &z); assert_eq!(a.fac, b.fac);
        assert_eq!(k.decrypt(&k.add(&a, &b)), m.iter().map(|&v| c(v as i128 * v as i128 + v as i128)).collect::<Vec<_>>());
    }
    #[test] fn lazy_relin_dot() {
        if T > 1 << 20 { return }
        let mut k = LCtx::new(5); let ev = k.evk(); let n = 8;
        let ms: Vec<Vec<i64>> = (0..2 * n).map(|r| (0..N as i64).map(|i| (i * (r as i64 + 3)) % 11 - 5).collect()).collect();
        let cs: Vec<LCt> = ms.iter().map(|m| k.encrypt(m)).collect();
        let mut cs2: Vec<LCt> = cs.iter().map(|c| c.clone_ct()).collect(); cs2[3] = k.mod_switch(&cs2[3]); // a lower-level operand
        let xs: Vec<&LCt> = cs2[..n].iter().collect(); let ys: Vec<&LCt> = cs2[n..].iter().collect();
        let d = k.dot(&xs, &ys, &ev); assert_eq!((d.parts.len(), d.level()), (2, 3));
        let want: Vec<i64> = (0..N).map(|i| c((0..n).map(|r| ms[r][i] as i128 * ms[n + r][i] as i128).sum())).collect();
        assert_eq!(k.decrypt(&d), want);
        // deeper: dot of dots
        let d2 = k.dot(&[&d, &d], &[&d, &cs[0]], &ev); let w0: Vec<i64> = (0..N).map(|i| c(2 * want[i] as i128 * want[i] as i128 - want[i] as i128 * want[i] as i128 + want[i] as i128 * ms[0][i] as i128)).collect();
        assert_eq!(k.decrypt(&d2), w0);
        // fallback path: same level, different factors (same messages, relabelled)
        let mut z = k.mul_const(&cs[1], 12345); z.fac = 12345;
        let d3 = k.dot(&[&cs[0], &z], &[&cs[2], &cs[3]], &ev);
        assert_eq!(k.decrypt(&d3), (0..N).map(|i| c(ms[0][i] as i128 * ms[2][i] as i128 + ms[1][i] as i128 * ms[3][i] as i128)).collect::<Vec<_>>());
    }
    #[test] fn plain_ops() {
        if T > 1 << 20 { return }
        let mut k = LCtx::new(4); let ev = k.evk(); let srv = LCtx::public(4); let n = 6;
        let ms: Vec<Vec<i64>> = (0..n).map(|r| (0..N as i64).map(|i| (i * (r as i64 + 2)) % 13 - 6).collect()).collect();
        let ws: Vec<Vec<i64>> = (0..n).map(|r| (0..N as i64).map(|i| (i * 31 + r as i64 * 7) % 2001 - 1000).collect()).collect();
        let cs: Vec<LCt> = ms.iter().map(|m| k.encrypt(m)).collect(); let ps: Vec<LPlain> = ws.iter().map(|w| srv.encode_plain(w)).collect();
        let cst = srv.encode_plain(&vec![-7; N]); assert_eq!(k.decrypt(&srv.mul_plain(&cs[0], &cst)), (0..N).map(|i| c(-7 * ms[0][i] as i128)).collect::<Vec<_>>());
        assert_eq!(cst.limbs[0], { let pm = srv.encode(&vec![-7; N]); srv.ntt_of(&pm, 0) }); // fast path = general path
        let y = srv.mul_plain(&cs[0], &ps[0]); assert_eq!(k.decrypt(&y), (0..N).map(|i| c(ms[0][i] as i128 * ws[0][i] as i128)).collect::<Vec<_>>());
        let sq = srv.mod_switch(&srv.mul(&cs[1], &cs[1], &ev)); // other level and factor, mixed in below
        let mut xs: Vec<&LCt> = cs.iter().collect(); xs[2] = &sq;
        let d = srv.dot_plain(&xs, &ps.iter().collect::<Vec<_>>());
        let want: Vec<i64> = (0..N).map(|i| c((0..n).map(|r| (if r == 2 { ms[1][i] * ms[1][i] } else { ms[r][i] }) as i128 * ws[r][i] as i128).sum())).collect();
        assert_eq!(k.decrypt(&d), want);
        let e = srv.add_plain(&d, &ws[0]); assert_eq!(k.decrypt(&e), (0..N).map(|i| c(want[i] as i128 + ws[0][i] as i128)).collect::<Vec<_>>());
        // then a ciphertext product on top
        let z = srv.mul(&e, &e, &ev); assert_eq!(k.decrypt(&z), (0..N).map(|i| { let v = c(want[i] as i128 + ws[0][i] as i128) as i128; c(v * v) }).collect::<Vec<_>>());
    }
    #[test] fn rotations_and_slot_sum() {
        if T > 1 << 20 { return }
        let mut k = LCtx::new(3); let gk = k.galois_keys(); let srv = LCtx::public(3);
        let m: Vec<i64> = (0..N as i64).map(|i| (i * 37) % 21 - 10).collect(); let x = k.encrypt(&m);
        // a single rotation is a permutation of the slots (checked against the plaintext automorphism)
        let r = srv.rotate(&x, 3, &gk.keys[0].1); let d = k.decrypt(&r);
        let mut a = d.clone(); a.sort(); let mut b = m.clone(); b.sort(); assert_eq!(a, b); assert_ne!(d, m);
        let total: i128 = m.iter().map(|&v| v as i128).sum();
        let s = srv.sum_slots(&x, &gk); assert_eq!(k.decrypt(&s), vec![c(total); N]);
        // after a product too (factor != 1, lower level)
        let ev = k.evk(); let y = srv.mod_switch(&srv.mul(&x, &x, &ev)); let s2 = srv.sum_slots(&y, &gk);
        assert_eq!(k.decrypt(&s2), vec![c(m.iter().map(|&v| v as i128 * v as i128).sum()); N]);
    }
    #[test] fn polynomials_and_luts() {
        if T > 1 << 20 { return }
        let mut k = LCtx::new(7); let ev = k.evk(); let srv = LCtx::public(7);
        let m: Vec<i64> = (0..N as i64).map(|i| i % 15 - 7).collect(); let x = k.encrypt(&m);
        // polynomial with large coefficients
        let cs = [5i64, -3, 1000, 0, -32000, 7, 1];
        let want: Vec<i64> = m.iter().map(|&v| c(cs.iter().enumerate().map(|(i, &ci)| ci as i128 * (v as i128).pow(i as u32)).sum())).collect();
        assert_eq!(k.decrypt(&srv.poly(&x, &cs, &ev)), want);
        // every degree up to 20, random coefficients
        let mut rng = Rng::new();
        for d in 0..=20usize { let cs: Vec<i64> = (0..=d).map(|_| rng.below(T) as i64 - (T / 2) as i64).collect(); if LCtx::poly_depth(d) + 1 > x.level() { continue }
            let r = srv.poly(&x, &cs, &ev); assert!(r.level() + LCtx::poly_depth(d) >= x.level(), "depth model");
            let want: Vec<i64> = m.iter().map(|&v| { let mut acc = 0i128; for &ci in cs.iter().rev() { acc = (acc * v as i128 + ci as i128).rem_euclid(T as i128) } c(acc) }).collect();
            assert_eq!(k.decrypt(&r), want, "degree {d}"); }
        // comparison LUT: sign(x) on [-7, 7] (degree 14)
        let sign: Vec<i64> = (-7..=7).map(|v: i64| v.signum()).collect(); let sg = srv.lut(&x, -7, &sign, &ev);
        assert_eq!(k.decrypt(&sg), m.iter().map(|&v| v.signum()).collect::<Vec<_>>()); assert!(sg.level() >= 1);
        // ReLU, then a branch-free select: relu(x) if x > 0 else 100 - x
        let relu = srv.lut(&x, -7, &(-7..=7).map(|v: i64| v.max(0)).collect::<Vec<_>>(), &ev);
        let pos = srv.lut(&x, -7, &(-7..=7).map(|v: i64| (v > 0) as i64).collect::<Vec<_>>(), &ev); // selector bit
        let alt = srv.add_plain(&srv.mul_const(&x, -1), &vec![100; N]); // 100 - x (fac 1)
        // sel = pos * relu + (1 - pos) * alt = pos * (relu - alt) + alt
        let (r2, a2) = srv.align(&relu, &alt); let diff = srv.add(&r2, &srv.mul_const(&a2, -1));
        let sel = srv.mul_sw(&pos, &diff, &ev); let (s2, a3) = srv.align(&sel, &alt); let out = srv.add(&s2, &a3);
        assert_eq!(k.decrypt(&out), m.iter().map(|&v| if v > 0 { v } else { 100 - v }).collect::<Vec<_>>());
    }
    #[test] fn relin_and_mod_switch_exact() {
        if T > 1 << 20 { return } // needs a small t (see module docs)
        let mut k = LCtx::new(4); let ev = k.evk();
        let m: Vec<i64> = (0..N as i64).map(|i| i % 17 - 8).collect(); let x = k.encrypt(&m);
        assert_eq!(k.decrypt(&x), m);
        let r = k.mul_raw(&x, &x); let want: Vec<i64> = m.iter().map(|&v| c(v as i128 * v as i128)).collect();
        assert_eq!(k.decrypt(&r), want, "3-part product");
        let r = k.relin(&r, &ev); assert_eq!(r.parts.len(), 2); assert_eq!(k.decrypt(&r), want, "relinearized");
        let s = k.mod_switch(&r); assert_eq!(s.level(), 3); assert_eq!(k.decrypt(&s), want, "mod switched");
    }
    #[test] fn deep_squaring_chain() {
        if T > 1 << 20 { return } // needs a small t (see module docs)
        // x^(2^d) with relin + mod switch after every product: depth grows with the number of limbs
        let levels = 8; let mut k = LCtx::new(levels); let ev = k.evk();
        let m: Vec<i64> = (0..N as i64).map(|i| i % 11 - 5).collect(); let mut x = k.encrypt(&m); let mut want: Vec<i128> = m.iter().map(|&v| v as i128).collect();
        let mut depth = 0;
        while x.level() >= 2 {
            x = k.mod_switch(&k.mul(&x, &x, &ev)); depth += 1;
            want = want.iter().map(|&v| c(v * v) as i128).collect();
            assert_eq!(k.decrypt(&x), want.iter().map(|&v| v as i64).collect::<Vec<_>>(), "depth {depth}");
        }
        assert_eq!(depth, levels - 1);
    }
    #[test] fn relin_free_with_mod_switch() {
        if T > 1 << 20 { return }
        // x^8 as a balanced tree: three products, a mod switch after each, no evaluation key. Works, but needs
        // headroom: switching a k-part ciphertext adds rounding noise times s^k (|s^8| ~ 2^50+), so it does NOT
        // reduce the limb count the way relinearized mod switching does (measured: 4 limbs fail, 6 pass).
        let mut k = LCtx::new(6); let m: Vec<i64> = (0..N as i64).map(|i| i % 23 - 11).collect(); let x = k.encrypt(&m);
        let x2 = k.mod_switch(&k.mul_any(&x, &x)); let x4 = k.mod_switch(&k.mul_any(&x2, &x2)); let x8 = k.mod_switch(&k.mul_any(&x4, &x4));
        assert_eq!((x8.parts.len(), x8.level()), (9, 3));
        let want: Vec<i64> = m.iter().map(|&v| c((v as i128).pow(8))).collect(); assert_eq!(k.decrypt(&x8), want);
    }
    #[test] #[ignore] fn leveled_bench() {
        for levels in [3usize, 6, 10] {
            let mut k = LCtx::new(levels); let ev = k.evk(); let m: Vec<i64> = (0..N as i64).collect(); let x = k.encrypt(&m);
            let reps = 5; let t0 = std::time::Instant::now(); let mut r = None; for _ in 0..reps { r = Some(k.mul_raw(&x, &x)) } let tm = t0.elapsed().as_secs_f64() / reps as f64;
            let r = r.unwrap(); let t0 = std::time::Instant::now(); let mut z = None; for _ in 0..reps { z = Some(k.relin(&r, &ev)) } let tr = t0.elapsed().as_secs_f64() / reps as f64;
            let z = z.unwrap(); let t0 = std::time::Instant::now(); for _ in 0..reps { std::hint::black_box(k.mod_switch(&z)); } let ts = t0.elapsed().as_secs_f64() / reps as f64;
            let ns = |s: f64| s / N as f64 * 1e9;
            println!("L={levels}: tensor {:.1} ns/slot, relin {:.1} ns/slot, mod_switch {:.1} ns/slot", ns(tm), ns(tr), ns(ts));
            if levels >= 3 { let xs: Vec<&LCt> = (0..16).map(|_| &x).collect(); let t0 = std::time::Instant::now(); std::hint::black_box(k.dot(&xs, &xs, &ev)); let a = t0.elapsed().as_secs_f64();
              let t0 = std::time::Instant::now(); let mut s = k.mod_switch(&k.mul(&x, &x, &ev)); for _ in 1..16 { s = k.add(&s, &k.mod_switch(&k.mul(&x, &x, &ev))) } std::hint::black_box(&s); let b = t0.elapsed().as_secs_f64();
              { let p = k.encode_plain(&(0..N as i64).map(|i| i % 100).collect::<Vec<_>>()); let ps: Vec<&LPlain> = (0..16).map(|_| &p).collect(); let xs: Vec<&LCt> = (0..16).map(|_| &x).collect();
              let t0 = std::time::Instant::now(); std::hint::black_box(k.dot_plain(&xs, &ps)); println!("      16-term plaintext dot at L={levels}: {:.0} ns/slot", ns(t0.elapsed().as_secs_f64())); }
            if levels <= 6 { let gk = k.galois_keys(); let _ = k.sum_slots(&x, &gk); let t0 = std::time::Instant::now(); std::hint::black_box(k.sum_slots(&x, &gk)); println!("      sum_slots (total in every slot) at L={levels}: {:.2} ms per ciphertext ({:.0} ns/slot)", t0.elapsed().as_secs_f64() * 1e3, ns(t0.elapsed().as_secs_f64())); }
            println!("      16-term dot at L={levels}: lazy relin {:.0} ns/slot, relin per product {:.0} ns/slot", ns(a), ns(b)); }
            // relin-free alternative: x^8 by 3 squarings with mod switches vs with relinearization
            if levels >= 4 { let t0 = std::time::Instant::now(); let x2 = k.mod_switch(&k.mul_any(&x, &x)); let x4 = k.mod_switch(&k.mul_any(&x2, &x2)); let x8 = k.mod_switch(&k.mul_any(&x4, &x4)); std::hint::black_box(&x8); let a = t0.elapsed().as_secs_f64();
              let t0 = std::time::Instant::now(); let y2 = k.mod_switch(&k.mul(&x, &x, &ev)); let y4 = k.mod_switch(&k.mul(&y2, &y2, &ev)); let y8 = k.mod_switch(&k.mul(&y4, &y4, &ev)); std::hint::black_box(&y8); let b = t0.elapsed().as_secs_f64();
              println!("      x^8 from L={levels}: relin-free + mod switch {:.0} ns/slot, relin + mod switch {:.0} ns/slot", ns(a), ns(b)); }
        }
    }
}

// ---------------- serialization and C ABI (lbgv_*) ----------------
// Ciphertext "BGL1": N u32, T u32, level u32, parts u32, fac u32, then parts * level * N u32 (NTT form).
// Evaluation key "BGE2": N, T, levels, alpha u32, then for each digit g < ceil(levels / alpha): b and a, each
// levels + alpha limbs (ciphertext primes then special primes).
// The moduli are fixed by (levels) and the build, so both sides recompute them; values are range-checked on load.
impl LCt {
    pub fn clone_ct(&self) -> LCt { LCt { parts: self.parts.clone(), fac: self.fac } }
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(24 + self.parts.len() * self.level() * N * 4); o.extend_from_slice(b"BGL1");
        for v in [N as u32, 0, self.level() as u32, self.parts.len() as u32, self.fac] { o.extend_from_slice(&v.to_le_bytes()) } // t: 0 = the loading context's
        for p in &self.parts { for l in p {
            #[cfg(target_endian = "little")] o.extend_from_slice(unsafe { std::slice::from_raw_parts(l.as_ptr() as *const u8, l.len() * 4) }); // u32 LE = its bytes
            #[cfg(not(target_endian = "little"))] for &z in l { o.extend_from_slice(&z.to_le_bytes()) } } } o
    }
    pub fn from_bytes(b: &[u8], ctx: &LCtx) -> Option<LCt> {
        let rd = |i: usize| -> Option<u32> { Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?)) };
        if b.get(0..4)? == b"BGS1" { // seed-compressed fresh ciphertext: header, seed, c0
            if rd(4)? as usize != N || rd(8)? != ctx.t || rd(16)? != 2 || rd(20)? != 1 { return None }
            let lv = rd(12)? as usize; if lv < 1 || lv > ctx.levels() || b.len() != 56 + lv * N * 4 { return None }
            let seed: [u8; 32] = b[24..56].try_into().ok()?; let mut c0 = vec![];
            for j in 0..lv { let q = ctx.qs[j]; let v: Vec<u32> = b[56 + 4 * N * j..56 + 4 * N * (j + 1)].chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
                if v.iter().fold(0u32, |m, &z| m.max(z)) >= q { return None } c0.push(v) }
            return Some(LCt { parts: vec![c0, ctx.expand_mask(&seed, lv)], fac: 1 }); }
        if b.get(0..4)? != b"BGL1" || rd(4)? as usize != N || (rd(8)? != 0 && rd(8)? != ctx.t) { return None }
        let (lv, np, fac) = (rd(12)? as usize, rd(16)? as usize, rd(20)?);
        if lv < 1 || lv > ctx.levels() || np < 2 || np > MAXP || fac == 0 || fac >= ctx.t || b.len() != 24 + np * lv * N * 4 { return None }
        let mut pos = 24; let mut parts = vec![];
        for _ in 0..np { let mut limbs = vec![]; for j in 0..lv { let q = ctx.qs[j];
            let v: Vec<u32> = b[pos..pos + 4 * N].chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect(); pos += 4 * N;
            if v.iter().fold(0u32, |m, &z| m.max(z)) >= q { return None } limbs.push(v) } parts.push(limbs) }
        Some(LCt { parts, fac })
    }
}
impl Evk {
    pub fn to_bytes(&self) -> Vec<u8> {
        let lv = self.b[0].len() - self.alpha; let mut o = vec![]; o.extend_from_slice(b"BGE2"); for v in [N as u32, self.t, lv as u32, self.alpha as u32] { o.extend_from_slice(&v.to_le_bytes()) }
        for (b, a) in self.b.iter().zip(&self.a) { for limb in b.iter().chain(a) { for &z in limb { o.extend_from_slice(&z.to_le_bytes()) } } } o
    }
    pub fn from_bytes(b: &[u8], ctx: &LCtx) -> Option<Evk> {
        let rd = |i: usize| -> Option<u32> { Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?)) };
        let l = ctx.levels();
        let (al, dg, nm) = (ctx.pp.len(), ctx.digits(), ctx.nmod());
        if b.get(0..4)? != b"BGE2" || rd(4)? as usize != N || rd(8)? != ctx.t || rd(12)? as usize != l || rd(16)? as usize != al || b.len() != 20 + dg * 2 * nm * N * 4 { return None }
        let mut pos = 20; let (mut bs, mut as_) = (vec![], vec![]);
        for _ in 0..dg { let mut two = vec![];
            for _ in 0..2 { let mut limbs = vec![]; for j in 0..nm { let q = ctx.modulus(j); let mut v = Vec::with_capacity(N);
                for _ in 0..N { let z = rd(pos)?; pos += 4; if z >= q { return None } v.push(z) } limbs.push(v) } two.push(limbs) }
            as_.push(two.pop().unwrap()); bs.push(two.pop().unwrap()); }
        Some(Evk { b: bs, a: as_, alpha: al, t: ctx.t })
    }
}
impl GKeys {
    /// "BGG1", count u32, then per key: g u32, length u64, evaluation-key bytes.
    pub fn to_bytes(&self) -> Vec<u8> { let mut o = b"BGG1".to_vec(); o.extend_from_slice(&(self.keys.len() as u32).to_le_bytes());
        for (g, k) in &self.keys { let b = k.to_bytes(); o.extend_from_slice(&(*g as u32).to_le_bytes()); o.extend_from_slice(&(b.len() as u64).to_le_bytes()); o.extend_from_slice(&b) } o }
    pub fn from_bytes(b: &[u8], ctx: &LCtx) -> Option<GKeys> {
        if b.get(0..4)? != b"BGG1" { return None } let n = u32::from_le_bytes(b.get(4..8)?.try_into().ok()?) as usize; if n == 0 || n > 256 { return None }
        let mut pos = 8; let mut keys = vec![];
        for _ in 0..n { let g = u32::from_le_bytes(b.get(pos..pos + 4)?.try_into().ok()?) as usize; let len = u64::from_le_bytes(b.get(pos + 4..pos + 12)?.try_into().ok()?) as usize; pos += 12;
            if g % 2 == 0 || g >= 2 * N { return None } let k = Evk::from_bytes(b.get(pos..pos.checked_add(len)?)?, ctx)?; pos += len; keys.push((g, k)) }
        let mut gs: Vec<usize> = keys.iter().map(|k| k.0).collect(); gs.sort(); gs.dedup();
        if pos != b.len() || gs.len() != keys.len() { return None } Some(GKeys { keys })
    }
    /// The key for Galois element g, if present.
    pub fn get(&self, g: usize) -> Option<&Evk> { self.keys.iter().find(|k| k.0 == g).map(|k| &k.1) }
    /// Whether this is exactly the set sum_slots needs, in its order.
    pub fn is_sum_set(&self) -> bool { self.keys.iter().map(|k| k.0).collect::<Vec<_>>() == LCtx::sum_elements() }
}
impl LCtx {
    /// Slots in rotation order: o[m] for m < N/2 is one orbit of the automorphism X -> X^3 on the plaintext slots,
    /// with X -> X^(3^k) moving the value at o[m + k] to o[m] (indices mod N/2). The other N/2 slots form the second
    /// orbit. Public (depends on N and t only).
    pub fn slot_orbit(&self) -> Vec<u32> {
        let tn = |v: &[i64]| -> Vec<u32> { let mut p: Vec<u32> = v.iter().map(|&x| x.rem_euclid(self.t as i64) as u32).collect(); self.tplan.fwd(&mut p); p };
        let mut a = vec![0i64; N]; a[1] = 1; let fa = tn(&a); let fb = tn(&aut_coeffs(&a, 3));
        let pos: std::collections::HashMap<u32, u32> = fa.iter().enumerate().map(|(i, &v)| (v, i as u32)).collect();
        let pm: Vec<u32> = fb.iter().map(|v| pos[v]).collect(); // after X -> X^3, slot i holds the old slot pm[i]
        let mut o = Vec::with_capacity(N / 2); let mut i = 0u32; for _ in 0..N / 2 { o.push(i); i = pm[i as usize] } o
    }
    /// Galois element for a left rotation by k positions in slot_orbit order: 3^k mod 2N.
    pub fn rot_element(k: usize) -> usize { let mut g = 1usize; for _ in 0..k % (N / 2) { g = g * 3 % (2 * N) } g }
    /// Galois keys for the given elements (odd, < 2N, distinct, at most 256).
    pub fn galois_keys_for(&mut self, gs: &[usize]) -> GKeys { GKeys { keys: gs.iter().map(|&g| (g, self.galois_key(g))).collect() } }
}
impl LCtx {
    /// Server-side context: moduli and NTT plans only, no secret (encrypt/decrypt must not be called).
    pub fn public(levels: usize) -> LCtx { Self::public_t(levels, T) }
    pub fn public_t(levels: usize, t: u32) -> LCtx { let mut c = LCtx::new_t(levels, t); for v in c.s.iter_mut().chain(c.s2.iter_mut()).chain(c.s_r.iter_mut()) { v.iter_mut().for_each(|z| *z = 0) } c.spow.clear(); c.keyless = true; c }
    /// Secret key export "BGLK": levels u32, then N ternary coefficients as i8. KEEP SECRET.
    pub fn export_key(&self) -> Vec<u8> { let mut o = if self.t == T { b"BGLK".to_vec() } else { b"BGLT".to_vec() }; o.extend_from_slice(&(self.levels() as u32).to_le_bytes());
        if self.t != T { o.extend_from_slice(&self.t.to_le_bytes()) } o.extend(self.sk.iter().map(|&x| x as u8)); o }
    pub fn import_key(b: &[u8]) -> Option<LCtx> {
        let (t, off) = if b.get(0..4)? == b"BGLK" { (T, 8) } else if b.get(0..4)? == b"BGLT" { (u32::from_le_bytes(b.get(8..12)?.try_into().ok()?), 12) } else { return None };
        if b.len() != off + N || !Self::valid_t(t) { return None } let l = u32::from_le_bytes(b[4..8].try_into().ok()?) as usize;
        if !(2..=13).contains(&l) { return None }
        let sk: Vec<i8> = b[off..].iter().map(|&x| x as i8).collect(); if sk.iter().any(|&x| !(-1..=1).contains(&x)) { return None }
        Some(LCtx::with_secret(l, sk, t))
    }
}
fn lguard<R>(dflt: R, f: impl FnOnce() -> R) -> R { std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(dflt) }
unsafe fn lsl<'a, T>(p: *const T, n: usize) -> &'a [T] { if p.is_null() || n == 0 { &[] } else { std::slice::from_raw_parts(p, n) } }
fn out_bytes(v: Vec<u8>, len: *mut usize) -> *mut u8 { let b = v.into_boxed_slice(); unsafe { *len = b.len() } Box::into_raw(b) as *mut u8 }
#[no_mangle] pub extern "C" fn lbgv_new(levels: u32) -> *mut LCtx { if !(2..=13).contains(&levels) { return std::ptr::null_mut() } lguard(std::ptr::null_mut(), || Box::into_raw(Box::new(LCtx::new(levels as usize)))) }
#[no_mangle] pub extern "C" fn lbgv_new_t(levels: u32, t: u32, public: bool) -> *mut LCtx { if !(2..=13).contains(&levels) || !LCtx::valid_t(t) { return std::ptr::null_mut() }
    lguard(std::ptr::null_mut(), || Box::into_raw(Box::new(if public { LCtx::public_t(levels as usize, t) } else { LCtx::new_t(levels as usize, t) }))) }
#[no_mangle] pub extern "C" fn lbgv_t(c: *const LCtx) -> u32 { if c.is_null() { 0 } else { unsafe { (*c).t } } }
#[no_mangle] pub extern "C" fn lbgv_new_public(levels: u32) -> *mut LCtx { if !(2..=13).contains(&levels) { return std::ptr::null_mut() } lguard(std::ptr::null_mut(), || Box::into_raw(Box::new(LCtx::public(levels as usize)))) }
#[no_mangle] pub unsafe extern "C" fn lbgv_new_from_key(p: *const u8, n: usize) -> *mut LCtx { let b = lsl(p, n); lguard(std::ptr::null_mut(), || LCtx::import_key(b).map_or(std::ptr::null_mut(), |c| Box::into_raw(Box::new(c)))) }
#[no_mangle] pub unsafe extern "C" fn lbgv_free_ctx(c: *mut LCtx) { if !c.is_null() { drop(Box::from_raw(c)) } }
#[no_mangle] pub unsafe extern "C" fn lbgv_levels(c: *const LCtx) -> u32 { if c.is_null() { 0 } else { (*c).levels() as u32 } }
#[no_mangle] pub unsafe extern "C" fn lbgv_export_key(c: *const LCtx, len: *mut usize) -> *mut u8 { if c.is_null() || len.is_null() || (*c).keyless { return std::ptr::null_mut() } out_bytes((*c).export_key(), len) }
#[no_mangle] pub unsafe extern "C" fn lbgv_evk(c: *mut LCtx, len: *mut usize) -> *mut u8 { if c.is_null() || len.is_null() || (*c).keyless { return std::ptr::null_mut() } lguard(std::ptr::null_mut(), || out_bytes((*c).evk().to_bytes(), len)) }
#[no_mangle] pub unsafe extern "C" fn lbgv_load_evk(c: *const LCtx, p: *const u8, n: usize) -> *mut Evk { if c.is_null() { return std::ptr::null_mut() } let b = lsl(p, n); lguard(std::ptr::null_mut(), || Evk::from_bytes(b, &*c).map_or(std::ptr::null_mut(), |e| Box::into_raw(Box::new(e)))) }
#[no_mangle] pub unsafe extern "C" fn lbgv_free_evk(e: *mut Evk) { if !e.is_null() { drop(Box::from_raw(e)) } }
#[no_mangle] pub unsafe extern "C" fn lbgv_encrypt(c: *mut LCtx, d: *const i32, n: usize) -> *mut LCt {
    if c.is_null() || (*c).keyless || n > N { return std::ptr::null_mut() } let m: Vec<i64> = lsl(d, n).iter().map(|&x| x as i64).collect();
    lguard(std::ptr::null_mut(), || Box::into_raw(Box::new((*c).encrypt(&m)))) }
/// Encrypt and serialize without mutating the context (fresh OS-seeded randomness per call): for worker threads.
#[no_mangle] pub unsafe extern "C" fn lbgv_encrypt_bytes(c: *const LCtx, d: *const i32, n: usize, len: *mut usize) -> *mut u8 {
    if c.is_null() || len.is_null() || (*c).keyless || n > N { return std::ptr::null_mut() } let m: Vec<i64> = lsl(d, n).iter().map(|&x| x as i64).collect();
    lguard(std::ptr::null_mut(), || { let mut rng = Rng::new(); out_bytes((*c).encrypt_seeded_bytes(&m, &mut rng), len) }) }
#[no_mangle] pub unsafe extern "C" fn lbgv_decrypt(c: *const LCtx, x: *const LCt, out: *mut i32, n: usize) -> bool {
    if c.is_null() || x.is_null() || out.is_null() || (*c).keyless || n > N { return false }
    match lguard(None, || Some((*c).decrypt(&*x))) { Some(v) => { let o = std::slice::from_raw_parts_mut(out, n); for i in 0..n { o[i] = v[i] as i32 } true } None => false } }
#[no_mangle] pub unsafe extern "C" fn lbgv_free(x: *mut LCt) { if !x.is_null() { drop(Box::from_raw(x)) } }
#[no_mangle] pub unsafe extern "C" fn lbgv_level(x: *const LCt) -> u32 { if x.is_null() { 0 } else { (*x).level() as u32 } }
#[no_mangle] pub unsafe extern "C" fn lbgv_parts(x: *const LCt) -> u32 { if x.is_null() { 0 } else { (*x).parts.len() as u32 } }
/// Relinearized product followed by a mod switch (the usual step of a deep program). The higher operand is
/// switched down to the lower one's level first; returns null at level 1 or for non-2-part operands.
#[no_mangle] pub unsafe extern "C" fn lbgv_mul(c: *const LCtx, x: *const LCt, y: *const LCt, e: *const Evk) -> *mut LCt {
    if c.is_null() || x.is_null() || y.is_null() || e.is_null() { return std::ptr::null_mut() }
    let (x, y, c) = (&*x, &*y, &*c); if x.level().min(y.level()) < 2 || x.parts.len() != 2 || y.parts.len() != 2 || (*e).b.len() != c.digits() { return std::ptr::null_mut() }
    lguard(std::ptr::null_mut(), || { let lo = x.level().min(y.level());
        let down = |v: &LCt| { let mut v = LCt { parts: v.parts.clone(), fac: v.fac }; while v.level() > lo { v = c.mod_switch(&v) } v };
        let (xs, ys); let (x, y) = if x.level() == y.level() { (x, y) } else { xs = down(x); ys = down(y); (&xs, &ys) };
        Box::into_raw(Box::new(c.relin_sw(&c.mul_raw(x, y), &*e))) }) }
/// x + y; if levels or factors differ, the higher operand is switched down / the factors aligned first.
#[no_mangle] pub unsafe extern "C" fn lbgv_add(c: *const LCtx, x: *const LCt, y: *const LCt) -> *mut LCt {
    if c.is_null() || x.is_null() || y.is_null() { return std::ptr::null_mut() }
    lguard(std::ptr::null_mut(), || { let (x, y, c) = (&*x, &*y, &*c);
        if x.level() == y.level() && x.fac == y.fac { return Box::into_raw(Box::new(c.add(x, y))) } // no copies when already aligned
        let (x, y) = c.align(x, y); Box::into_raw(Box::new(c.add(&x, &y))) }) }
/// sum_i x_i y_i with one relinearization (lazy relin) and one mod switch. xs, ys: arrays of n pointers.
#[no_mangle] pub unsafe extern "C" fn lbgv_dot(c: *const LCtx, xs: *const *const LCt, ys: *const *const LCt, n: usize, e: *const Evk) -> *mut LCt {
    if c.is_null() || xs.is_null() || ys.is_null() || e.is_null() || n == 0 || n > 1 << 20 { return std::ptr::null_mut() }
    let (xs, ys) = (lsl(xs, n), lsl(ys, n)); if xs.iter().chain(ys).any(|p| p.is_null()) { return std::ptr::null_mut() }
    let xs: Vec<&LCt> = xs.iter().map(|&p| &*p).collect(); let ys: Vec<&LCt> = ys.iter().map(|&p| &*p).collect(); let c = &*c;
    if (*e).b.len() != c.digits() || xs.iter().chain(&ys).any(|v| v.parts.len() != 2 || v.level() < 2) { return std::ptr::null_mut() }
    lguard(std::ptr::null_mut(), || Box::into_raw(Box::new(c.dot(&xs, &ys, &*e)))) }
#[no_mangle] pub unsafe extern "C" fn lbgv_encode_plain(c: *const LCtx, d: *const i32, n: usize) -> *mut LPlain {
    if c.is_null() || n > N { return std::ptr::null_mut() } let m: Vec<i64> = lsl(d, n).iter().map(|&x| x as i64).collect();
    lguard(std::ptr::null_mut(), || Box::into_raw(Box::new((*c).encode_plain(&m)))) }
#[no_mangle] pub unsafe extern "C" fn lbgv_free_plain(p: *mut LPlain) { if !p.is_null() { drop(Box::from_raw(p)) } }
#[no_mangle] pub unsafe extern "C" fn lbgv_plain_bytes(p: *const LPlain) -> usize { if p.is_null() { 0 } else { (*p).limbs.len() * N * 4 } }
#[no_mangle] pub unsafe extern "C" fn lbgv_mul_plain(c: *const LCtx, x: *const LCt, p: *const LPlain) -> *mut LCt {
    if c.is_null() || x.is_null() || p.is_null() || (*x).level() < 2 || (*p).limbs.len() != (*c).levels() { return std::ptr::null_mut() }
    lguard(std::ptr::null_mut(), || Box::into_raw(Box::new((*c).mul_plain(&*x, &*p)))) }
#[no_mangle] pub unsafe extern "C" fn lbgv_add_plain(c: *const LCtx, x: *const LCt, d: *const i32, n: usize) -> *mut LCt {
    if c.is_null() || x.is_null() || n > N { return std::ptr::null_mut() } let m: Vec<i64> = lsl(d, n).iter().map(|&v| v as i64).collect();
    lguard(std::ptr::null_mut(), || Box::into_raw(Box::new((*c).add_plain(&*x, &m)))) }
/// sum_i x_i p_i (plaintext weights), one mod switch.
/// Masked one-hot upload: parts are [r = k] for k < B (r secret, fresh), s public with x = r + s (mod B) per slot.
/// out[j] = [x = j] = sum_k [s = j - k] [r = k]: B mask encodes and B plaintext dots, one level.
impl LCtx {
    pub fn shift_onehot(&self, parts: &[&LCt], s: &[i32]) -> Option<Vec<LCt>> {
        let b = parts.len(); if b == 0 || b > 256 || s.len() > N || s.iter().any(|&v| v < 0 || v as usize >= b) { return None }
        if parts.iter().any(|x| x.parts.len() != 2 || x.level() < 2 || x.level() != parts[0].level()) { return None }
        // the 0/1 plaintexts are scaled by the prime the product drops (mod t): the outputs keep the parts' factor
        // (noise is unchanged: slot values are uniform mod t in coefficient form either way)
        let c = (self.qs[parts[0].level() - 1] as u64 % self.t as u64) as i64;
        // only shift values that occur contribute (a mask of zeros adds nothing): b x (distinct values) products, so a
        // one-row run costs b products, not b^2
        let used: Vec<usize> = (0..b).filter(|&v| s.contains(&(v as i32))).collect();
        if used.is_empty() { return None }
        let masks: Vec<LPlain> = pmap(used.len(), |u| self.encode_plain(&(0..N).map(|i| if i < s.len() && s[i] as usize == used[u] { c } else { 0 }).collect::<Vec<_>>()));
        Some(pmap(b, |j| { let xs: Vec<&LCt> = used.iter().map(|&v| parts[(j + b - v) % b]).collect(); let ps: Vec<&LPlain> = masks.iter().collect();
            let mut y = self.dot_plain(&xs, &ps); y.fac = parts[0].fac; y }))
    }
}
impl LCtx {
    /// out[r] = sum_i w[r][i] x_i for a k x d matrix of small integers (each row's sum |w| < 2^30), all x_i at one level
    /// with one factor. One pass over the inputs: slot tiles of every input feed every output's accumulator tile
    /// (k separate linear combinations would stream all d inputs from memory k times). No level is used.
    pub fn mat_small(&self, xs: &[&LCt], w: &[i32], k: usize) -> Option<Vec<LCt>> {
        let d = xs.len(); if d == 0 || k == 0 || w.len() != k * d { return None }
        let (l, fac, np) = (xs[0].level(), xs[0].fac, xs[0].parts.len());
        if xs.iter().any(|x| x.level() != l || x.fac != fac || x.parts.len() != np) || l < 1 { return None }
        if self.qs[..l].iter().any(|&q| q < 1 << 30) { return None }
        // |sum| < 2^29 * 2^31 = 2^60; + q 2^30 (>= 2^60) keeps it positive and below q 2^32 for reduce_u64
        if (0..k).any(|r| w[r * d..(r + 1) * d].iter().map(|&v| v.unsigned_abs() as u64).sum::<u64>() >= 1 << 29) { return None }
        // nonzero weights per row, as (input, weight)
        let rows: Vec<Vec<(usize, i32)>> = (0..k).map(|r| (0..d).filter(|&i| w[r * d + i] != 0).map(|i| (i, w[r * d + i])).collect()).collect();
        const CH: usize = 64; // slot tile: d inputs x 64 slots x 4 bytes stay in L1/L2 while every row reads them
        let blocks: Vec<Vec<Vec<u32>>> = pmap(l * np, |z| { let (j, pi) = (z / np, z % np); let m = self.ms[j]; let off = (m.q as u64) << 30;
            let mut out: Vec<Vec<u32>> = (0..k).map(|_| vec![0u32; N]).collect(); let mut acc = [0u64; CH];
            let ys: Vec<&[u32]> = xs.iter().map(|x| &x.parts[pi][j][..]).collect();
            for t0 in (0..N).step_by(CH) {
                for (r, row) in rows.iter().enumerate() { dot_small_tile(&mut acc, &ys, row, t0, off);
                    let red = reduce_u64(&acc, m); out[r][t0..t0 + CH].copy_from_slice(&red); } }
            out });
        Some((0..k).map(|r| LCt { parts: (0..np).map(|pi| (0..l).map(|j| blocks[j * np + pi][r].clone()).collect()).collect(), fac }).collect())
    }
}
/// acc[s] = off + sum over (i, c) of c * ys[i][t0 + s], s < 64, in signed 64-bit lanes held in registers.
fn dot_small_tile(acc: &mut [u64; 64], ys: &[&[u32]], row: &[(usize, i32)], t0: usize, off: u64) {
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx2") { unsafe { dot_small_tile_avx2(acc, ys, row, t0, off) }; return }
    for s in 0..64 { let mut v: i64 = 0; for &(i, c) in row { v += c as i64 * ys[i][t0 + s] as i64 } acc[s] = (v + off as i64) as u64 }
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn dot_small_tile_avx2(acc: &mut [u64; 64], ys: &[&[u32]], row: &[(usize, i32)], t0: usize, off: u64) {
    use std::arch::x86_64::*;
    // no lane-crossing converts: mul_epi32 reads the even u32 of each 64-bit lane; a 32-bit shift brings up the odd ones.
    // Accumulators hold even slots (0,2,4,6) and odd slots (1,3,5,7) of each 8; interleaved back at the end.
    let mut ev = [0i64; 32]; let mut od = [0i64; 32];
    for g in (0..64).step_by(32) {
        let mut e = [_mm256_setzero_si256(); 4]; let mut o = [_mm256_setzero_si256(); 4];
        for &(i, c) in row { let cv = _mm256_set1_epi64x(c as i64); let p = ys.get_unchecked(i).as_ptr().add(t0 + g);
            for u in 0..4 { let v = _mm256_loadu_si256(p.add(8 * u) as *const __m256i);
                e[u] = _mm256_add_epi64(e[u], _mm256_mul_epi32(v, cv)); o[u] = _mm256_add_epi64(o[u], _mm256_mul_epi32(_mm256_srli_epi64(v, 32), cv)); } }
        for u in 0..4 { _mm256_storeu_si256(ev.as_mut_ptr().add(g / 2 + 4 * u) as *mut __m256i, e[u]); _mm256_storeu_si256(od.as_mut_ptr().add(g / 2 + 4 * u) as *mut __m256i, o[u]); } }
    for z in 0..32 { acc[2 * z] = (ev[z] + off as i64) as u64; acc[2 * z + 1] = (od[z] + off as i64) as u64; }
}
#[no_mangle] pub unsafe extern "C" fn lbgv_mat_small(c: *const LCtx, xs: *const *const LCt, n: usize, w: *const i32, k: usize, out: *mut *mut LCt) -> bool {
    if c.is_null() || xs.is_null() || w.is_null() || out.is_null() || n == 0 || n > 1 << 16 || k == 0 || k > 1 << 16 { return false }
    let xs = lsl(xs, n); if xs.iter().any(|p| p.is_null()) { return false } let xs: Vec<&LCt> = xs.iter().map(|&p| &*p).collect();
    match (*c).mat_small(&xs, lsl(w, n * k), k) { Some(v) => { for (j, x) in v.into_iter().enumerate() { *out.add(j) = Box::into_raw(Box::new(x)) } true } None => false }
}
#[no_mangle] pub unsafe extern "C" fn lbgv_shift_onehot(c: *const LCtx, xs: *const *const LCt, n: usize, s: *const i32, len: usize, out: *mut *mut LCt) -> bool {
    if c.is_null() || xs.is_null() || s.is_null() || out.is_null() || n == 0 || n > 256 || len > N { return false }
    let xs = lsl(xs, n); if xs.iter().any(|p| p.is_null()) { return false } let xs: Vec<&LCt> = xs.iter().map(|&p| &*p).collect();
    match (*c).shift_onehot(&xs, lsl(s, len)) { Some(v) => { for (j, x) in v.into_iter().enumerate() { *out.add(j) = Box::into_raw(Box::new(x)) } true } None => false }
}
#[no_mangle] pub unsafe extern "C" fn lbgv_dot_plain(c: *const LCtx, xs: *const *const LCt, ps: *const *const LPlain, n: usize) -> *mut LCt {
    if c.is_null() || xs.is_null() || ps.is_null() || n == 0 || n > 1 << 20 { return std::ptr::null_mut() }
    let (xs, ps) = (lsl(xs, n), lsl(ps, n)); if xs.iter().any(|p| p.is_null()) || ps.iter().any(|p| p.is_null()) { return std::ptr::null_mut() }
    let c = &*c; let xs: Vec<&LCt> = xs.iter().map(|&p| &*p).collect(); let ps: Vec<&LPlain> = ps.iter().map(|&p| &*p).collect();
    if xs.iter().any(|v| v.level() < 2) || ps.iter().any(|p| p.limbs.len() != c.levels()) { return std::ptr::null_mut() }
    lguard(std::ptr::null_mut(), || Box::into_raw(Box::new(c.dot_plain(&xs, &ps)))) }
#[no_mangle] pub unsafe extern "C" fn lbgv_galois_keys(c: *mut LCtx, len: *mut usize) -> *mut u8 { if c.is_null() || len.is_null() || (*c).keyless { return std::ptr::null_mut() } lguard(std::ptr::null_mut(), || out_bytes((*c).galois_keys().to_bytes(), len)) }
#[no_mangle] pub unsafe extern "C" fn lbgv_load_galois(c: *const LCtx, p: *const u8, n: usize) -> *mut GKeys { if c.is_null() { return std::ptr::null_mut() } let b = lsl(p, n); lguard(std::ptr::null_mut(), || GKeys::from_bytes(b, &*c).map_or(std::ptr::null_mut(), |g| Box::into_raw(Box::new(g)))) }
#[no_mangle] pub unsafe extern "C" fn lbgv_free_galois(g: *mut GKeys) { if !g.is_null() { drop(Box::from_raw(g)) } }
/// Every slot := the total of all slots (no level used).
/// Rotation order of the slots (see slot_orbit): writes N/2 indices.
#[no_mangle] pub unsafe extern "C" fn lbgv_slot_orbit(c: *const LCtx, out: *mut u32) -> bool { if c.is_null() || out.is_null() { return false }
    lguard(false, || { for (i, v) in (*c).slot_orbit().into_iter().enumerate() { *out.add(i) = v } true }) }
/// Galois keys for n given elements (BGG1 bytes).
#[no_mangle] pub unsafe extern "C" fn lbgv_galois_keys_for(c: *mut LCtx, gs: *const u32, n: usize, len: *mut usize) -> *mut u8 {
    if c.is_null() || gs.is_null() || len.is_null() || n == 0 || n > 256 || (*c).keyless { return std::ptr::null_mut() }
    let mut v: Vec<usize> = lsl(gs, n).iter().map(|&g| g as usize).collect(); if v.iter().any(|&g| g % 2 == 0 || g >= 2 * N || g == 1) { return std::ptr::null_mut() }
    v.sort(); v.dedup(); if v.len() != n { return std::ptr::null_mut() }
    lguard(std::ptr::null_mut(), || out_bytes((*c).galois_keys_for(&v).to_bytes(), len)) }
/// n rotations of x sharing one decomposition (see rotate_hoisted); `switch` also drops one level. False if a key is missing.
#[no_mangle] pub unsafe extern "C" fn lbgv_rotate_hoisted(c: *const LCtx, x: *const LCt, gk: *const GKeys, gs: *const u32, n: usize, switch: bool, out: *mut *mut LCt) -> bool {
    if c.is_null() || x.is_null() || gk.is_null() || gs.is_null() || out.is_null() || n == 0 || n > 256 || (*x).parts.len() != 2 || (switch && (*x).level() < 2) { return false }
    let mut rots = vec![]; for &g in lsl(gs, n) { match (*gk).get(g as usize) { Some(k) if k.b.len() == (*c).digits() => rots.push((g as usize, k)), _ => return false } }
    lguard(false, || { for (j, y) in (*c).rotate_hoisted(&*x, &rots, switch).into_iter().enumerate() { *out.add(j) = Box::into_raw(Box::new(y)) } true }) }
/// x(X) -> x(X^g) with the key for g from gk (null if absent).
#[no_mangle] pub unsafe extern "C" fn lbgv_rotate(c: *const LCtx, x: *const LCt, gk: *const GKeys, g: u32) -> *mut LCt {
    if c.is_null() || x.is_null() || gk.is_null() || (*x).parts.len() != 2 { return std::ptr::null_mut() }
    let k = match (*gk).get(g as usize) { Some(k) => k, None => return std::ptr::null_mut() }; if k.b.len() != (*c).digits() { return std::ptr::null_mut() }
    lguard(std::ptr::null_mut(), || Box::into_raw(Box::new((*c).rotate(&*x, g as usize, k)))) }
#[no_mangle] pub unsafe extern "C" fn lbgv_sum_slots(c: *const LCtx, x: *const LCt, g: *const GKeys) -> *mut LCt {
    if c.is_null() || x.is_null() || g.is_null() || (*x).parts.len() != 2 || !(*g).is_sum_set() || (*g).keys.iter().any(|k| k.1.b.len() != (*c).digits()) { return std::ptr::null_mut() }
    lguard(std::ptr::null_mut(), || Box::into_raw(Box::new((*c).sum_slots(&*x, &*g)))) }
/// sum_i c_i x^i (coefficients mod t); null if the depth does not fit the remaining levels.
#[no_mangle] pub unsafe extern "C" fn lbgv_poly(c: *const LCtx, x: *const LCt, cs: *const i32, n: usize, e: *const Evk) -> *mut LCt {
    if c.is_null() || x.is_null() || e.is_null() || n == 0 || n > 1025 || (*x).parts.len() != 2 || (*e).b.len() != (*c).digits() { return std::ptr::null_mut() }
    let cs: Vec<i64> = lsl(cs, n).iter().map(|&v| v as i64).collect(); let d = cs.iter().rposition(|&v| v.rem_euclid((*c).t as i64) != 0).unwrap_or(0);
    let need = LCtx::poly_depth(d) + 1; // + 1 level left to decrypt
    if (*x).level() < need { return std::ptr::null_mut() }
    lguard(std::ptr::null_mut(), || Box::into_raw(Box::new((*c).poly(&*x, &cs, &*e)))) }
/// f(x) for x in [lo, lo + n) from a table of n values (interpolated over Z_t).
#[no_mangle] pub unsafe extern "C" fn lbgv_lut(c: *const LCtx, x: *const LCt, lo: i64, vals: *const i32, n: usize, e: *const Evk) -> *mut LCt {
    if n == 0 || n > 1025 { return std::ptr::null_mut() } let v: Vec<i64> = lsl(vals, n).iter().map(|&v| v as i64).collect();
    let cs: Vec<i32> = LCtx::interpolate(lo, &v, (*c).t).into_iter().map(|v| v as i32).collect(); lbgv_poly(c, x, cs.as_ptr(), cs.len(), e) }
#[no_mangle] pub unsafe extern "C" fn lbgv_mul_scalar(c: *const LCtx, x: *const LCt, k: i64) -> *mut LCt {
    if c.is_null() || x.is_null() { return std::ptr::null_mut() } lguard(std::ptr::null_mut(), || { let k = k.rem_euclid((*c).t as i64); let k = if k > (*c).t as i64 / 2 { k - (*c).t as i64 } else { k }; Box::into_raw(Box::new((*c).mul_const(&*x, k))) }) } // centered: noise grows by |k| <= t/2
#[no_mangle] pub unsafe extern "C" fn lbgv_sub(c: *const LCtx, x: *const LCt, y: *const LCt) -> *mut LCt {
    if c.is_null() || x.is_null() || y.is_null() { return std::ptr::null_mut() }
    lguard(std::ptr::null_mut(), || { let c = &*c; let (a, b) = c.align(&*x, &*y); Box::into_raw(Box::new(c.add(&a, &c.mul_const(&b, -1)))) }) } // -1, not t - 1: the noise is multiplied by the integer
/// c0 + sum_i k_i x_i (result factor 1). switch: 1 = mod switch after (unless the noise growth is tiny), 0 = never.
#[no_mangle] pub unsafe extern "C" fn lbgv_lin_comb(c: *const LCtx, xs: *const *const LCt, ks: *const i32, n: usize, c0: i64, switch: bool) -> *mut LCt {
    if c.is_null() || xs.is_null() || ks.is_null() || n == 0 || n > 1 << 16 { return std::ptr::null_mut() }
    let xs = lsl(xs, n); if xs.iter().any(|p| p.is_null()) { return std::ptr::null_mut() }
    let xs: Vec<&LCt> = xs.iter().map(|&p| &*p).collect(); let ks: Vec<i64> = lsl(ks, n).iter().map(|&v| v as i64).collect();
    if xs.iter().any(|x| x.parts.len() < 2 || x.parts.len() > 3) { return std::ptr::null_mut() }
    lguard(std::ptr::null_mut(), || Box::into_raw(Box::new((*c).lin_comb_sw(&xs, &ks, c0, xs[0], switch)))) }
/// x * y without relinearization (3 parts, aligned levels, then one mod switch): for products that only flow linearly
/// into results the key holder decrypts (it decrypts with s^2; no evaluation key involved).
#[no_mangle] pub unsafe extern "C" fn lbgv_mul_raw(c: *const LCtx, x: *const LCt, y: *const LCt) -> *mut LCt {
    if c.is_null() || x.is_null() || y.is_null() || (*x).parts.len() != 2 || (*y).parts.len() != 2 { return std::ptr::null_mut() }
    let (x, y, c) = (&*x, &*y, &*c); let lo = x.level().min(y.level()); if lo < 2 { return std::ptr::null_mut() }
    lguard(std::ptr::null_mut(), || { let down = |v: &LCt| { let mut v = v.clone_ct(); while v.level() > lo { v = c.mod_switch(&v) } v };
        let r = c.mul_raw(&down(x), &down(y)); Box::into_raw(Box::new(if lo >= 3 { c.mod_switch(&r) } else { r })) }) } // 3 parts never go to level 1
#[no_mangle] pub unsafe extern "C" fn lbgv_mod_switch(c: *const LCtx, x: *const LCt) -> *mut LCt {
    if c.is_null() || x.is_null() || (*x).level() < 2 { return std::ptr::null_mut() } lguard(std::ptr::null_mut(), || Box::into_raw(Box::new((*c).mod_switch(&*x)))) }
/// x switched down to `level` with a chosen message factor (scaled mod t before the switches, which divide that noise
/// away), so inputs that reach one level by different paths share one factor. The factor is x's own, or with `once`
/// the one x would have after a single plain switch from level + 1 (x.fac / q_level): what fresh inputs carry.
#[no_mangle] pub unsafe extern "C" fn lbgv_mod_switch_keep(c: *const LCtx, x: *const LCt, level: usize, once: bool) -> *mut LCt {
    if c.is_null() || x.is_null() || level < 1 || level > (*x).level() || (once && level >= (*c).qs.len()) { return std::ptr::null_mut() }
    let c = &*c; let f = if once { mm((*x).fac, tinv(c.qs[level] as u64, c.t), c.t) } else { (*x).fac };
    lguard(std::ptr::null_mut(), || c.to_level_fac(&*x, level, f).map_or(std::ptr::null_mut(), |y| Box::into_raw(Box::new(y.into_owned())))) }
#[no_mangle] pub unsafe extern "C" fn lbgv_serialize(x: *const LCt, len: *mut usize) -> *mut u8 { if x.is_null() || len.is_null() { return std::ptr::null_mut() } out_bytes((*x).to_bytes(), len) }
#[no_mangle] pub unsafe extern "C" fn lbgv_deserialize(c: *const LCtx, p: *const u8, n: usize) -> *mut LCt { if c.is_null() { return std::ptr::null_mut() } let b = lsl(p, n); lguard(std::ptr::null_mut(), || LCt::from_bytes(b, &*c).map_or(std::ptr::null_mut(), |x| Box::into_raw(Box::new(x)))) }
#[cfg(test)]
mod prof_tests {
    use super::*;
    #[test] #[ignore] fn lut_profile() {
        let mut k = LCtx::new(7); let ev = k.evk(); let m: Vec<i64> = (0..N as i64).map(|i| i % 15 - 7).collect(); let x = k.encrypt(&m);
        let sign: Vec<i64> = (-7..=7).map(|v: i64| v.signum()).collect();
        for _ in 0..3 { let t = std::time::Instant::now(); let _ = k.lut(&x, -7, &sign, &ev); eprintln!("lut total {:.1} ms", t.elapsed().as_secs_f64() * 1e3); }
        let t = std::time::Instant::now(); for _ in 0..5 { std::hint::black_box(k.mul_sw(&x, &x, &ev)); } eprintln!("mul_sw at L=7: {:.2} ms", t.elapsed().as_secs_f64() * 1e3 / 5.0);
        let t = std::time::Instant::now(); for _ in 0..5 { std::hint::black_box(k.mod_switch(&x)); } eprintln!("mod_switch at L=7: {:.2} ms", t.elapsed().as_secs_f64() * 1e3 / 5.0);
        let x3 = k.mul_raw(&x, &x); let t = std::time::Instant::now(); for _ in 0..5 { std::hint::black_box(k.relin(&x3, &ev)); } eprintln!("relin at L=7: {:.2} ms", t.elapsed().as_secs_f64() * 1e3 / 5.0);
        let t = std::time::Instant::now(); for _ in 0..5 { std::hint::black_box(k.mul_raw(&x, &x)); } eprintln!("tensor at L=7: {:.2} ms", t.elapsed().as_secs_f64() * 1e3 / 5.0);
        let t = std::time::Instant::now(); for _ in 0..5 { std::hint::black_box(k.mul_const(&x, 12345)); } eprintln!("mul_const at L=7: {:.2} ms", t.elapsed().as_secs_f64() * 1e3 / 5.0);
        let t = std::time::Instant::now(); for _ in 0..5 { std::hint::black_box(k.add(&x, &x)); } eprintln!("add at L=7: {:.2} ms", t.elapsed().as_secs_f64() * 1e3 / 5.0);
        let t = std::time::Instant::now(); for _ in 0..5 { std::hint::black_box(x.clone()); } eprintln!("clone at L=7: {:.2} ms", t.elapsed().as_secs_f64() * 1e3 / 5.0);
    }
}
#[cfg(test)]
mod onehot_tests {
    use super::*;
    /// Any binary function of two k-valued inputs from one-hot encodings: f(a, b) = sum_i oh_a[i] * g_i,
    /// g_i = sum_j f(i, j) oh_b[j] (scalar combinations), one lazy-relin dot. Depth 2.
    #[test] fn onehot_binary_function() {
        if T > 1 << 20 { return }
        let k = 8usize; let lv: usize = std::env::var("OH_L").ok().and_then(|v| v.parse().ok()).unwrap_or(3); let mut c = LCtx::new(lv); let ev = c.evk();
        let a: Vec<i64> = (0..N as i64).map(|i| (i * 5) % k as i64).collect(); let b: Vec<i64> = (0..N as i64).map(|i| (i * 3 + 1) % k as i64).collect();
        let oh = |v: &[i64], t: usize| -> Vec<i64> { v.iter().map(|&x| (x == t as i64) as i64).collect() };
        let ca: Vec<LCt> = (0..k).map(|t| c.encrypt(&oh(&a, t))).collect(); let cb: Vec<LCt> = (0..k).map(|t| c.encrypt(&oh(&b, t))).collect();
        let f = |i: i64, j: i64| -> i64 { if i > j { (i - j) * (i - j) } else { -3 * j + i * j } }; // arbitrary table
        let t0 = std::time::Instant::now();
        let g: Vec<LCt> = (0..k).map(|i| { let ks: Vec<i64> = (0..k).map(|j| f(i as i64, j as i64)).collect(); c.lin_comb_sw(&cb.iter().collect::<Vec<_>>(), &ks, 0, &cb[0], false) }).collect();
        let t1 = std::time::Instant::now();
        let r = c.dot(&ca.iter().collect::<Vec<_>>(), &g.iter().collect::<Vec<_>>(), &ev);
        let t2 = std::time::Instant::now();
        assert_eq!(c.decrypt(&r), (0..N).map(|s| f(a[s], b[s])).collect::<Vec<_>>());
        eprintln!("one-hot binary function, k = {k}, L = {lv}: scalar combinations {:.1} ms, lazy dot {:.1} ms, total {:.0} ns/element, level left {}",
            (t1 - t0).as_secs_f64() * 1e3, (t2 - t1).as_secs_f64() * 1e3, (t2 - t0).as_secs_f64() / N as f64 * 1e9, r.level());
    }
}
#[cfg(test)]
mod relin_prof {
    use super::*;
    #[test] #[ignore] fn relin_profile() {
        if T > 1 << 20 { return }
        for lv in [3usize, 5, 8] { let mut c = LCtx::new(lv); let ev = c.evk();
            let x = c.encrypt(&vec![3; 8]); let y = c.encrypt(&vec![5; 8]);
            let tm = |f: &dyn Fn()| { f(); let t = std::time::Instant::now(); for _ in 0..10 { f() } t.elapsed().as_secs_f64() * 100.0 };
            let raw = c.mul_raw(&x, &y);
            let a = tm(&|| { let _ = c.mul_raw(&x, &y); }); let b = tm(&|| { let _ = c.relin(&raw, &ev); }); let b2 = tm(&|| { let _ = c.relin_sw(&raw, &ev); }); let d = tm(&|| { let _ = c.mod_switch(&x); });
            let e = tm(&|| { let mut v = raw.parts[2].clone(); for j in 0..lv { c.plans[j].inv(&mut v[j]) } });
            eprintln!("L={lv} alpha={}: tensor {a:.2} ms, relin {b:.2} ms, relin+switch merged {b2:.2} ms, mod_switch {d:.2} ms, {lv} inverse NTTs {e:.2} ms", c.pp.len());
        }
    }
}
#[cfg(test)]
mod merge_noise {
    use super::*;
    fn phase_bits(c: &LCtx, x: &LCt) -> f64 { let mut x = x.clone_ct(); while x.level() > 1 { x = c.mod_switch(&x) } let (q, m) = (c.qs[0], c.ms[0]);
        let v: Vec<u32> = (0..N).map(|i| { let mut a = x.parts[0][0][i]; for k in 1..x.parts.len() { a = ad(a, m.mul(x.parts[k][0][i], c.spow[k][0][i]), q) } a }).collect();
        let co = c.intt(&v, 0); co.iter().map(|&u| { let u = u as i64; let u = if u > q as i64 / 2 { u - q as i64 } else { u }; u.unsigned_abs() }).max().unwrap() as f64 }
    #[test] #[ignore] fn merged_vs_separate() {
        for lv in [3usize, 5, 8] { let mut c = LCtx::new(lv); let ev = c.evk(); let x = c.encrypt(&vec![3; 8]); let y = c.encrypt(&vec![5; 8]); let raw = c.mul_raw(&x, &y);
            let a = c.mod_switch(&c.relin(&raw, &ev)); let b = c.relin_sw(&raw, &ev);
            assert_eq!(c.decrypt(&a)[..8], c.decrypt(&b)[..8]);
            eprintln!("L={lv}: separate log2|phase| {:.1}, merged {:.1}, raw (3-part, switched) {:.1}", phase_bits(&c, &a).log2(), phase_bits(&c, &b).log2(), phase_bits(&c, &c.mod_switch(&raw)).log2()); }
    }
}
#[cfg(test)]
mod seeded {
    use super::*;
    #[test] fn seeded_roundtrip() {
        let c = LCtx::new(4); let srv = LCtx::public(4); let mut rng = Rng::new();
        let m: Vec<i64> = (0..N as i64).map(|i| (i * 7919) % 1000 - 500).collect();
        let b = c.encrypt_seeded_bytes(&m, &mut rng); assert_eq!(b.len(), 56 + 4 * N * 4);
        let x = LCt::from_bytes(&b, &srv).unwrap(); let y = LCt::from_bytes(&x.to_bytes(), &c).unwrap();
        let d = c.decrypt(&y); for i in 0..N { assert_eq!(d[i], m[i]) }
        let mut bad = b.clone(); bad[30] ^= 1; let z = LCt::from_bytes(&bad, &c).unwrap(); assert_ne!(c.decrypt(&z)[..16], m[..16]); // a different mask
        assert!(LCt::from_bytes(&b[..b.len() - 1], &c).is_none());
    }
}
#[cfg(test)]
mod enc_prof {
    use super::*;
    #[test] #[ignore]
    fn encrypt_profile() {
        let mut c = LCtx::new(6); let m: Vec<i64> = (0..N as i64).map(|i| i & 1).collect();
        let t = std::time::Instant::now(); for _ in 0..50 { std::hint::black_box(c.encrypt(&m)); } let te = t.elapsed().as_secs_f64() * 20.0;
        let t = std::time::Instant::now(); for _ in 0..50 { std::hint::black_box(c.encode(&m)); } let tc = t.elapsed().as_secs_f64() * 20.0;
        let q = c.qs[0]; let t = std::time::Instant::now(); for _ in 0..50 { for _ in 0..6 { let a: Vec<u32> = (0..N).map(|_| c.rng.below(q)).collect(); std::hint::black_box(a); } } let tr = t.elapsed().as_secs_f64() * 20.0;
        let v: Vec<i64> = (0..N as i64).collect(); let t = std::time::Instant::now(); for _ in 0..50 { for j in 0..6 { std::hint::black_box(c.ntt_of(&v, j)); } } let tn = t.elapsed().as_secs_f64() * 20.0;
        eprintln!("L6 encrypt {:.2} ms: encode {:.2}, uniform 6 limbs {:.2}, ntt_of 6 limbs {:.2}", te, tc, tr, tn);
    }
}
#[cfg(test)]
mod mask_prof {
    use super::*;
    #[test] #[ignore] fn mask_profile() {
        let c = LCtx::new(4); let seed = [7u8; 32];
        let t = std::time::Instant::now(); for _ in 0..200 { std::hint::black_box(c.expand_mask(&seed, 4)); } eprintln!("expand_mask L4 {:.3} ms", t.elapsed().as_secs_f64() * 5.0);
        let mut v = vec![0u32; N]; let mut st;
        let t = std::time::Instant::now(); for _ in 0..800 { st = crate::chacha::Stream::new(seed, [0u8; 12]); st.fill_below(2147352577, &mut v); std::hint::black_box(&v); } eprintln!("fill_below one limb {:.4} ms", t.elapsed().as_secs_f64() * 1000.0 / 800.0);
    }
}
#[cfg(test)]
mod t_param {
    use super::*;
    #[test] fn other_plaintext_moduli() {
        for t in [65537u32, 163841, 557057] {
            let mut k = LCtx::new_t(6, t); let srv = LCtx::public_t(6, t);
            let ev = Evk::from_bytes(&k.evk().to_bytes(), &srv).unwrap();
            let tt = t as i64; let c = |v: i64| { let r = v.rem_euclid(tt); if r > tt / 2 { r - tt } else { r } };
            let a: Vec<i64> = (0..N as i64).map(|i| (i * 7919) % 2001 - 1000).collect(); let b: Vec<i64> = (0..N as i64).map(|i| (i * 104729) % 301 - 150).collect();
            let (x, y) = (LCt::from_bytes(&k.encrypt(&a).to_bytes(), &srv).unwrap(), LCt::from_bytes(&k.encrypt(&b).to_bytes(), &srv).unwrap());
            // depth 4: ((x y) y) y) y
            let mut z = srv.mul(&x, &y, &ev); let mut want: Vec<i64> = (0..N).map(|i| c(a[i] * b[i])).collect();
            for _ in 0..3 { z = srv.mul(&z, &y, &ev); for i in 0..N { want[i] = c(want[i] as i64 * b[i]) } }
            let got = k.decrypt(&LCt::from_bytes(&z.to_bytes(), &k).unwrap()); for i in 0..N { assert_eq!(got[i], want[i], "t {t} slot {i}") }
            // lut over small values
            let s: Vec<i64> = (0..N as i64).map(|i| i % 9 - 4).collect(); let xs = k.encrypt(&s);
            let vals: Vec<i64> = (-4..=4).map(|v: i64| v * v * v - 7).collect(); let l = srv.lut(&xs, -4, &vals, &ev);
            let got = k.decrypt(&l); for i in 0..N { assert_eq!(got[i], c(s[i].pow(3) - 7)) }
            // seeded upload round trip and key export
            let mut rng = Rng::new(); let bb = k.encrypt_seeded_bytes(&a, &mut rng); let r = LCt::from_bytes(&bb, &srv).unwrap(); assert_eq!(k.decrypt(&r)[..64], a.iter().map(|&v| c(v)).collect::<Vec<_>>()[..64]);
            let k2 = LCtx::import_key(&k.export_key()).unwrap(); assert_eq!(k2.t, t); assert_eq!(k2.decrypt(&r)[..8], k.decrypt(&r)[..8]);
        }
        assert!(LCtx::valid_t(163841) && !LCtx::valid_t(163843) && !LCtx::valid_t(1073479681));
    }
}
#[cfg(test)]
mod t_depth {
    use super::*;
    #[test] #[ignore] fn depth_by_t() {
        for t in [65537u32, 163841, 557057, 786433] { let lv = 13; let mut k = LCtx::new_t(lv, t); let ev = k.evk(); let tt = t as i64;
            let c = |v: i64| { let r = v.rem_euclid(tt); if r > tt / 2 { r - tt } else { r } };
            let a: Vec<i64> = (0..N as i64).map(|i| (i * 7919) % (tt - 1) - tt / 2).collect(); let mut x = k.encrypt(&a); let mut want = a.clone(); let mut ok_depth = 0;
            for d in 1..lv { x = k.mul_sw(&x, &x, &ev); for w in want.iter_mut() { *w = c(*w * *w) } if k.decrypt(&x) == want { ok_depth = d } else { break } }
            println!("t {t}: squarings exact to depth {ok_depth} of {}", lv - 1); }
    }
}
#[cfg(test)]
mod t_dot {
    use super::*;
    #[test] fn dot_other_t() {
        for t in [65537u32, 786433] { for lv in [3usize, 4, 5] { let mut k = LCtx::new_t(lv, t); let ev = k.evk(); let tt = t as i64;
            let c = |v: i64| { let r = v.rem_euclid(tt); if r > tt / 2 { r - tt } else { r } };
            let a: Vec<i64> = (0..N as i64).map(|i| i % 3).collect(); let b: Vec<i64> = (0..N as i64).map(|i| i % 50).collect();
            let (x, y) = (k.encrypt(&a), k.encrypt(&b)); let y2 = k.mod_switch(&y);
            let x2 = k.mul_const(&k.mod_switch(&x), 5); let x3 = k.mod_switch(&x);
            let d = k.dot(&[&x, &x2, &x3, &x2], &[&y, &y2, &y2, &y], &ev); let got = k.decrypt(&d);
            let bad = (0..N).filter(|&i| got[i] != c(12 * a[i] * b[i])).count(); println!("t {t} L {lv}: dot bad {bad}");
            let (p, q) = k.align(&k.mul_sw(&x, &y, &ev), &k.mul_sw(&x, &y2, &ev)); let m = k.add(&p, &q); let got = k.decrypt(&m);
            let bad2 = (0..N).filter(|&i| got[i] != c(2 * a[i] * b[i])).count(); println!("t {t} L {lv}: mul_sw+add bad {bad2}"); } }
    }
}
#[cfg(test)]
mod lincomb_levels {
    use super::*;
    #[test] fn multi_level() {
        let mut k = LCtx::new(5); let ev = k.evk(); let t = k.t as i64; let c = |v: i64| { let r = v.rem_euclid(t); if r > t / 2 { r - t } else { r } };
        let m: Vec<Vec<i64>> = (0..4).map(|j| (0..N as i64).map(|i| (i * (j + 3)) % 5 - 2).collect()).collect();
        let e: Vec<LCt> = (0..4).map(|j| k.encrypt(&m[j])).collect();
        let x0 = e[0].clone_ct(); let x1 = k.mod_switch(&e[1]); let x2 = k.mul_sw(&e[2], &e[3], &ev); // level 4, fac != 1
        let x3 = k.mul_const(&k.mod_switch(&k.mod_switch(&e[3])), 7); // level 3
        let want = |ks: &[i64], c0: i64| -> Vec<i64> { (0..N).map(|i| c(ks[0] * m[0][i] + ks[1] * m[1][i] + ks[2] * m[2][i] * m[3][i] + ks[3] * 7 * m[3][i] + c0)).collect() };
        for (ks, c0, sw) in [(vec![1i64, 1, 1, 1], 0i64, true), (vec![3, -2, 5, 1], 4, true), (vec![0, 1, 0, -1], 1, false), (vec![-1, 0, 1, 0], 0, true), (vec![1, 1, 1, 1], -1, false)] {
            let r = k.lin_comb_sw(&[&x0, &x1, &x2, &x3], &ks, c0, &x0, sw); let got = k.decrypt(&r);
            let w = want(&ks, c0); let bad = (0..N).filter(|&i| got[i] != w[i]).count(); assert_eq!(bad, 0, "ks {ks:?} c0 {c0} sw {sw} level {} fac {}", r.level(), r.fac);
        }
    }
}
#[cfg(test)]
mod shift_prof {
    use super::*;
    #[test] #[ignore] fn shift_profile() {
        for lv in [4usize, 6] { let mut c = LCtx::new(lv); let s: Vec<i32> = (0..N as i32).map(|i| i % 4).collect();
            let parts: Vec<LCt> = (0..4).map(|k| c.encrypt(&(0..N).map(|i| (i % 4 == k) as i64).collect::<Vec<_>>())).collect(); let pr: Vec<&LCt> = parts.iter().collect();
            let m: Vec<i64> = (0..N).map(|i| (i % 4 == 1) as i64).collect();
            let tm = |f: &dyn Fn()| { f(); let t = std::time::Instant::now(); for _ in 0..10 { f() } t.elapsed().as_secs_f64() * 100.0 };
            let te = tm(&|| { std::hint::black_box(c.encode_plain(&m)); }); let tc = tm(&|| { std::hint::black_box(c.encode(&m)); });
            let p = c.encode_plain(&m); let ps = vec![&p; 4]; let td = tm(&|| { std::hint::black_box(c.dot_plain(&pr, &ps)); });
            let ts = tm(&|| { std::hint::black_box(c.shift_onehot(&pr, &s)); });
            eprintln!("L{lv}: encode_plain {te:.2} ms (slot encode {tc:.2}), dot_plain(4) {td:.2} ms, shift_onehot B=4 {ts:.2} ms (pool)"); }
    }
}
#[cfg(test)]
mod lin_prof {
    use super::*;
    #[test] #[ignore] fn lin_profile() {
        let mut c = LCtx::new(2); let xs: Vec<LCt> = (0..64).map(|f| c.encrypt(&(0..N as i64).map(|i| (i * (f + 3) + f) % 16).collect::<Vec<_>>())).collect();
        let xr: Vec<&LCt> = xs.iter().collect(); let ks: Vec<i64> = (0..64).map(|f| ((f * 5) % 17) - 8).collect();
        let t = std::time::Instant::now(); for _ in 0..20 { std::hint::black_box(c.lin_comb_sw(&xr, &ks, 0, &xs[0], false)); } let a = t.elapsed().as_secs_f64() * 50.0;
        let ops: Vec<(&LCt, i64)> = xr.iter().zip(&ks).map(|(x, &k)| (*x, k)).collect();
        let t = std::time::Instant::now(); for _ in 0..20 { std::hint::black_box(c.lin_raw(&ops, 2, 1)); } let b = t.elapsed().as_secs_f64() * 50.0;
        let mut c7 = LCtx::new(7); let x7: Vec<LCt> = (0..16).map(|f| c7.encrypt(&(0..N as i64).map(|i| (i + f) % 2).collect::<Vec<_>>())).collect();
        let o7: Vec<(&LCt, i64)> = x7.iter().enumerate().map(|(f, x)| (x, (f as i64 % 5) - 2)).collect();
        for _ in 0..3 { std::hint::black_box(c7.lin_raw(&o7, 7, 1)); }
        let t = std::time::Instant::now(); for _ in 0..40 { std::hint::black_box(c7.lin_raw(&o7, 7, 1)); } let b7 = t.elapsed().as_secs_f64() * 25.0;
        eprintln!("16-term L7 lin_raw {b7:.3} ms ({:.1} GB/s)", 16.0 * 14.0 * N as f64 * 4.0 / (b7 * 1e6));
        let mut acc = vec![0u64; N]; let t = std::time::Instant::now(); for _ in 0..20 { for x in &xs { mac_small(&mut acc, &x.parts[0][0], 3) } } let d = t.elapsed().as_secs_f64() * 50.0;
        let w: Vec<i32> = (0..64 * 64).map(|z| (((z / 64) * 7 + (z % 64) * 5) % 17) as i32 - 8).collect();
        let t = std::time::Instant::now(); for _ in 0..3 { std::hint::black_box(c.mat_small(&xr, &w, 64)); } let e = t.elapsed().as_secs_f64() * 1000.0 / 3.0;
        eprintln!("mat_small 64x64 L2: {e:.2} ms ({:.3} ns per slot-mac)", e * 1e6 / (64.0 * 64.0 * 4.0 * N as f64));
        eprintln!("64-term L2: lin_comb_sw {a:.3} ms, lin_raw {b:.3} ms, bare 64 mac_small over one limb-part {d:.3} ms (x4 = {:.3})", d * 4.0);
        let ys: Vec<&[u32]> = xs.iter().map(|x| &x.parts[0][0][..]).collect(); let off = ((1u64 << 61) / c.ms[0].q as u64 + 1) * c.ms[0].q as u64;
        let t = std::time::Instant::now(); for _ in 0..20 { unsafe { lin_small_avx2(&mut acc, &ys, &ks, off) } std::hint::black_box(&acc); } let g = t.elapsed().as_secs_f64() * 50.0;
        let t = std::time::Instant::now(); for _ in 0..20 { std::hint::black_box(reduce_u64(&acc, c.ms[0])); } let h = t.elapsed().as_secs_f64() * 50.0;
        eprintln!("register-blocked 64 inputs over one limb-part {g:.3} ms (x4 = {:.3}; {:.1} GB/s), reduce one limb-part {h:.3} ms", g * 4.0, 64.0 * N as f64 * 4.0 / (g * 1e6));
    }
}
#[cfg(test)]
mod packed {
    use super::*;
    #[test] fn pack_and_rotate() {
        let mut c = LCtx::new(3); let o = c.slot_orbit(); assert_eq!(o.len(), N / 2);
        let mut seen = vec![false; N]; for &i in &o { assert!(!seen[i as usize]); seen[i as usize] = true }
        let (cols, n, w) = (5usize, 7usize, 16usize); let t = c.t as i64;
        let mut m = vec![0i64; N]; for j in 0..cols { for r in 0..n { m[o[j * w + r] as usize] = (j * 100 + r) as i64 } }
        let x = c.encrypt(&m); let gs: Vec<usize> = (1..cols).map(|j| LCtx::rot_element(j * w)).collect(); let gk = c.galois_keys_for(&gs);
        for j in 0..cols { let y = if j == 0 { x.clone_ct() } else { c.rotate(&x, gs[j - 1], gk.get(gs[j - 1]).unwrap()) }; let d = c.decrypt(&y);
            for r in 0..n { assert_eq!(d[o[r] as usize].rem_euclid(t), (j * 100 + r) as i64, "column {j} row {r}") } }
        let ser = GKeys::from_bytes(&gk.to_bytes(), &c).unwrap(); assert!(!ser.is_sum_set() && ser.get(gs[0]).is_some());
    }
}
#[cfg(test)]
mod hoist {
    use super::*;
    #[test] fn hoisted_matches_rotate() {
        let mut c = LCtx::new(4); let o = c.slot_orbit(); let t = c.t as i64;
        let mut m = vec![0i64; N]; for j in 0..6 { for r in 0..9 { m[o[j * 32 + r] as usize] = (j * 1000 + r * 7) as i64 - 3000 } }
        let x = c.encrypt(&m); let gs: Vec<usize> = (1..6).map(|j| LCtx::rot_element(j * 32)).collect(); let gk = c.galois_keys_for(&gs);
        let rots: Vec<(usize, &Evk)> = gs.iter().map(|&g| (g, gk.get(g).unwrap())).collect();
        for sw in [false, true] { let hs = c.rotate_hoisted(&x, &rots, sw);
            for (j, h) in hs.iter().enumerate() { assert_eq!(h.level(), if sw { 3 } else { 4 }); let d = c.decrypt(h);
                for r in 0..9 { let want = ((j + 1) * 1000 + r * 7) as i64 - 3000; assert_eq!((d[o[r] as usize] - want).rem_euclid(t), 0, "sw {sw} col {} row {r}", j + 1) } } }
        // a product of two switched rotations at the remaining levels stays exact
        let ev = c.evk(); let hs = c.rotate_hoisted(&x, &rots, true); let p = c.mul(&hs[0], &hs[1], &ev); let d = c.decrypt(&p);
        for r in 0..9 { let a = 1000 + r as i64 * 7 - 3000; let b = 2000 + r as i64 * 7 - 3000; assert_eq!((d[o[r] as usize] - a * b).rem_euclid(t), 0) }
    }
}
