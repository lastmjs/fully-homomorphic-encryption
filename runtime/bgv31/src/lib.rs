//! Secret-key RNS-BGV, N = 2^14, t = 65537, three 31-bit primes (logQ ≈ 93; 128-bit security needs
//! logQ ≤ 438 at N = 2^14 for ternary secrets, so this is far inside the bound).
//! Ciphertexts are stored in NTT form per limb. Plaintext slots: m ∈ Z_t^N via an NTT mod t.
//! Decryption: m = [c0 + c1 s (+ c2 s^2)]_Q mod t (centered).
use tfhe_ntt::prime32::Plan;
pub mod chacha;
pub mod pool;
pub mod leveled;
#[global_allocator]
static GLOBAL: pool::Pool = pool::Pool;

pub const LOGN: usize = 14;
pub const N: usize = 1 << LOGN;
#[cfg(not(any(feature = "tbig", feature = "tbig2")))]
pub const T: u32 = 65537;
/// Second 30-bit plaintext prime, for CRT with `tbig` (combined plaintext space ≈ 2^60).
#[cfg(feature = "tbig2")]
pub const T: u32 = 1073479681;
/// 30-bit plaintext prime (≡ 1 mod 2N): totals up to ±2^29. Needs ell >= 2 for sums, ell >= 4 for products.
#[cfg(feature = "tbig")]
pub const T: u32 = 1073643521;
#[cfg(not(any(feature = "ell2", feature = "ell4", feature = "ell5")))]
pub const ELL: usize = 3;
#[cfg(feature = "ell4")]
pub const ELL: usize = 4;
#[cfg(feature = "ell5")]
pub const ELL: usize = 5;
/// Two limbs (logQ ≈ 62): linear-only data (add, sum, scalar affine, one product returned to the key holder if noise allows).
#[cfg(feature = "ell2")]
pub const ELL: usize = 2;
/// Secrets per shared mask in the shared-mask format: a block is (a, b_1..b_SK), b_i = -a s_i + t e_i + m_i.
pub const SK: usize = 4;

fn is_prime(n: u64) -> bool { if n < 2 { return false } let mut d = 2; while d * d <= n { if n % d == 0 { return false } d += 1 } true }
fn powmod(mut a: u64, mut e: u64, m: u64) -> u64 { let mut r = 1u64; a %= m; while e > 0 { if e & 1 == 1 { r = r * a % m } a = a * a % m; e >>= 1 } r }

/// Buffered OS randomness (getrandom = the kernel CSPRNG).
/// ChaCha20 keyed with 32 fresh bytes from the kernel CSPRNG, rekeyed from the kernel every 2^16 words
/// (the standard OS-seeded CSPRNG construction; avoids a syscall per few bytes).
struct Rng { st: chacha::Stream, left: u32 }
impl Rng {
    fn new() -> Self { Rng { st: Self::fresh(), left: 1 << 16 } }
    fn fresh() -> chacha::Stream { let mut k = [0u8; 32]; getrandom::getrandom(&mut k).expect("OS randomness"); chacha::Stream::new(k, [0u8; 12]) }
    #[inline(always)] fn u32(&mut self) -> u32 {
        if self.left == 0 { self.st = Self::fresh(); self.left = 1 << 16 }
        self.left -= 1; self.st.next()
    }
    /// out[i] uniform in [0, q): bulk rejection sampling from the stream (rekeyed first if fewer than 2 words
    /// per output remain, which covers the rejections with overwhelming margin).
    pub(crate) fn fill_below(&mut self, q: u32, out: &mut [u32]) {
        if (self.left as usize) < 2 * out.len() + 128 { self.st = Self::fresh(); self.left = 1 << 16 }
        assert!(out.len() < (1 << 15), "fill_below: at most 2^15 words per call");
        let before = self.st.words_used(); self.st.fill_below(q, out); self.left = self.left.saturating_sub((self.st.words_used() - before) as u32); }
    /// Uniform in [0, q) by rejection.
    fn below(&mut self, q: u32) -> u32 { let lim = u32::MAX - chacha::rem_small(u32::MAX, q); loop { let x = self.u32(); if x < lim { return chacha::rem_small(x, q) } } }
    /// Centered binomial, eta = 21 (variance 10.5, sigma ≈ 3.24), the usual RLWE error width.
    /// n centered-binomial samples (same distribution as cbd), from the stream in bulk.
    pub(crate) fn cbd_vec(&mut self, n: usize) -> Vec<i64> {
        if (self.left as usize) < 2 * n + 16 { self.st = Self::fresh(); self.left = 1 << 16 }
        assert!(2 * n < (1 << 16), "cbd_vec: at most 2^15 samples per call");
        let mut w = vec![0u32; 2 * n]; self.st.fill_raw(&mut w); self.left -= 2 * n as u32;
        w.chunks_exact(2).map(|p| (p[0] & 0x1f_ffff).count_ones() as i64 - (p[1] & 0x1f_ffff).count_ones() as i64).collect() }
    fn cbd(&mut self) -> i64 { let a = self.u32() & 0x1f_ffff; let b = self.u32() & 0x1f_ffff; a.count_ones() as i64 - b.count_ones() as i64 }
    fn ternary(&mut self) -> i64 { loop { let x = self.u32() & 3; if x < 3 { return x as i64 - 1 } } }
}

pub struct Ctx {
    pub qs: [u32; ELL],
    plans: Vec<Plan>,
    tplan: Plan,
    qinv_neg: [u32; ELL],   // -q^{-1} mod 2^32 (Montgomery)
    r_mod: [u64; ELL],      // 2^32 mod q
    r2_mont: [u64; ELL],    // 2^64 mod q (to undo Montgomery R^-1 with one more Montgomery step)
    s: Vec<Vec<u32>>,       // secret key, NTT form per limb
    s2: Vec<Vec<u32>>,      // s^2, NTT form per limb
    spow: Vec<Vec<Vec<u32>>>,
    shared: Vec<Vec<Vec<u32>>>, // SK independent secrets for the shared-mask format, NTT form
    sk_coeffs: Vec<Vec<i8>>,    // secret and shared-mask secrets in coefficient form (for export_key)
    pub key_id: u64,            // random, not derived from the secret; stored with the key
 // s^k for k = 0..=12, NTT form per limb (spow[1] = s)
    rng: Rng,
}

/// An encrypted vector: `cts[k][part][limb][coeff]`, degree 1 (2 parts) or 2 (3 parts).
/// An encoded plaintext vector: per block, per limb, NTT form (reusable operand for plain ops).
pub struct PVec { pub len: usize, pub blocks: Vec<Vec<Vec<u32>>> }
/// Bind `$x` to a standard-form view of itself (normalizing a lazily-factored vector once).
macro_rules! std_form { ($x:ident) => { let __n = $x.normalized(); let $x: &EVec = __n.as_ref().unwrap_or($x); }; }
pub struct EVec { pub len: usize, pub cts: Vec<Vec<Vec<Vec<u32>>>>,
    /// For fresh ordinary encryptions only: the 32-byte ChaCha20 seed each block's mask c1 was expanded from.
    pub seeds: Option<Vec<[u8; 32]>>,
    /// Random id of the key this vector is encrypted under (0 inside pure-Rust ops; set and checked at the C ABI).
    pub key_id: u64,
    /// Lazy Montgomery factor: stored coefficients are (true value) * R^-rk mod q, R = 2^32. Products of
    /// ciphertexts leave their R^-1 in place instead of paying 3 correction multiplies; linear ops keep it;
    /// decryption, serialization and every other op normalize first (see `normalized`).
    pub rk: u8 }

impl Ctx {
    /// Fresh random key.
    pub fn new() -> Ctx {
        let mut rng = Rng::new();
        let secrets: Vec<Vec<i8>> = (0..=SK).map(|_| (0..N).map(|_| rng.ternary() as i8).collect()).collect();
        let id = loop { let id = (rng.u32() as u64) << 32 | rng.u32() as u64; if id != 0 { break id } };
        Self::from_secrets(secrets, rng, id)
    }
    /// Key export: "BGK2", T, ELL, N (u32 LE), key id (u64 LE), then (1 + SK) * N ternary coefficients as i8. KEEP SECRET.
    pub fn export_key(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(24 + (1 + SK) * N); o.extend_from_slice(b"BGK2");
        for v in [T, ELL as u32, N as u32] { o.extend_from_slice(&v.to_le_bytes()) } o.extend_from_slice(&self.key_id.to_le_bytes());
        for sv in &self.sk_coeffs { o.extend(sv.iter().map(|&x| x as u8)) } o
    }
    /// Key import (validated: parameters must match this build; coefficients must be ternary).
    pub fn import_key(b: &[u8]) -> Option<Ctx> {
        if b.len() != 24 + (1 + SK) * N || &b[0..4] != b"BGK2" { return None }
        let rd = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        if rd(4) != T || rd(8) as usize != ELL || rd(12) as usize != N { return None }
        let id = u64::from_le_bytes(b[16..24].try_into().unwrap()); if id == 0 { return None }
        let secrets: Vec<Vec<i8>> = b[24..].chunks(N).map(|c| c.iter().map(|&x| x as i8).collect()).collect();
        if secrets.iter().flatten().any(|&x| !(-1..=1).contains(&x)) { return None }
        Some(Self::from_secrets(secrets, Rng::new(), id))
    }
    fn from_secrets(secrets: Vec<Vec<i8>>, rng: Rng, key_id: u64) -> Ctx {
        let qs = moduli();
        assert!(qs.iter().all(|&q| q > (1 << 30)), "Garner fast path assumes 31-bit primes");
        let plans: Vec<Plan> = qs.iter().map(|&q| Plan::try_new(N, q).unwrap()).collect();
        let tplan = Plan::try_new(N, T).unwrap();
        let mut qinv_neg = [0u32; ELL]; let mut r_mod = [0u64; ELL]; let mut r2_mont = [0u64; ELL];
        for i in 0..ELL { let q = qs[i]; let mut x: u32 = 1; for _ in 0..5 { x = x.wrapping_mul(2u32.wrapping_sub(q.wrapping_mul(x))) } qinv_neg[i] = x.wrapping_neg(); r_mod[i] = (1u64 << 32) % q as u64; r2_mont[i] = ((1u128 << 64) % q as u128) as u64; }
        let sc: Vec<i64> = secrets[0].iter().map(|&x| x as i64).collect();
        let mut c = Ctx { qs, plans, tplan, qinv_neg, r_mod, r2_mont, s: vec![], s2: vec![], spow: vec![], shared: vec![], rng, sk_coeffs: vec![], key_id };
        c.s = c.lift_ntt(&sc);
        c.s2 = (0..ELL).map(|l| { let mut o = vec![0u32; N]; c.plans[l].mul_accumulate(&mut o, &c.s[l], &c.s[l]); o }).collect();
        let mut spow = vec![c.lift_ntt(&{ let mut one = vec![0i64; N]; one[0] = 1; one })];
        for k in 1..=12 { let prev: &Vec<Vec<u32>> = &spow[k - 1]; let nx = (0..ELL).map(|l| { let mut o = vec![0u32; N]; c.plans[l].mul_accumulate(&mut o, &prev[l], &c.s[l]); for z in o.iter_mut() { *z %= c.qs[l] } o }).collect(); spow.push(nx); }
        c.spow = spow;
        c.shared = secrets[1..].iter().map(|sv| { let v: Vec<i64> = sv.iter().map(|&x| x as i64).collect(); c.lift_ntt(&v) }).collect();
        c.sk_coeffs = secrets;
        c
    }
    /// Center a scalar mod T: same plaintext effect, smallest noise growth.
    fn reduce_t(c: i64) -> i64 { let r = c.rem_euclid(T as i64); if r > T as i64 / 2 { r - T as i64 } else { r } }
    /// For block k of a vector of length len: None if the block is full, else the NTT plaintext with c in the
    /// valid slots and 0 in the padding (so constants never leak into padding that sum/decrypt_total would count).
    fn partial_const(&self, len: usize, k: usize, c: i64) -> Option<Vec<Vec<u32>>> {
        let valid = len.saturating_sub(k * N).min(N); if valid == N { return None }
        Some(self.lift_ntt(&self.encode(&vec![c; valid])))
    }
    /// Highest ciphertext part count the key holder can decrypt (powers s^0..s^12).
    pub const MAX_PARTS: usize = 13;
    /// Small signed coefficients -> NTT form in every limb.
    fn lift_ntt(&self, v: &[i64]) -> Vec<Vec<u32>> {
        // usual case (fresh encryptions at t = 65537, encoded plaintexts): every |x| < min q, so x mod q is
        // x + (q if x < 0): branchless and vectorized. Otherwise a general reduction per limb.
        let qmin = *self.qs.iter().min().unwrap() as i64;
        let small = v.iter().fold(true, |ok, &x| ok & (x > -qmin) & (x < qmin));
        (0..ELL).map(|l| { let q = self.qs[l] as i64;
            let mut p: Vec<u32> = if small { v.iter().map(|&x| (x + ((x >> 63) & q)) as u32).collect() }
                else { v.iter().map(|&x| x.rem_euclid(q) as u32).collect() };
            self.plans[l].fwd(&mut p); p }).collect()
    }
    /// Encode up to N slot values (mod t) into plaintext polynomial coefficients (centered).
    fn encode(&self, m: &[i64]) -> Vec<i64> {
        let mut p: Vec<u32> = (0..N).map(|i| if i < m.len() { m[i].rem_euclid(T as i64) as u32 } else { 0 }).collect();
        self.tplan.inv(&mut p); self.tplan.normalize(&mut p);
        p.into_iter().map(|x| if x > T / 2 { x as i64 - T as i64 } else { x as i64 }).collect()
    }
    fn decode(&self, coeffs: &[u32]) -> Vec<i64> {
        let mut p = coeffs.to_vec(); self.tplan.fwd(&mut p);
        p.into_iter().map(|x| if x > T / 2 { x as i64 - T as i64 } else { x as i64 }).collect()
    }
    /// Encrypt one block of N slots: c1 = a (uniform), c0 = -a s + t e + m.
    fn expand_mask(&self, seed: &[u8; 32]) -> Vec<Vec<u32>> {
        (0..ELL).map(|l| { let mut nonce = [0u8; 12]; nonce[0] = l as u8; let mut st = chacha::Stream::new(*seed, nonce); let q = self.qs[l];
            (0..N).map(|_| st.below(q)).collect() }).collect()
    }
    fn encrypt_block_seeded(&mut self, m: &[i64]) -> (Vec<Vec<Vec<u32>>>, [u8; 32]) {
        let pm = self.encode(m);
        let te: Vec<i64> = (0..N).map(|i| pm[i] + T as i64 * self.rng.cbd()).collect();
        let te = self.lift_ntt(&te);
        let seed: [u8; 32] = core::array::from_fn(|_| self.rng.u32() as u8);
        let mask = self.expand_mask(&seed);
        let mut c0 = vec![]; let mut c1 = vec![];
        for (l, a) in mask.into_iter().enumerate() {
            let q = self.qs[l];
            let mut as_ = vec![0u32; N]; self.plans[l].mul_accumulate(&mut as_, &a, &self.s[l]);
            c0.push((0..N).map(|i| { let v = te[l][i] + q - as_[i]; if v >= q { v - q } else { v } }).collect()); // te, as_ < q < 2^31
            c1.push(a);
        }
        (vec![c0, c1], seed)
    }
    pub fn encrypt(&mut self, m: &[i64]) -> EVec {
        let blocks: Vec<&[i64]> = if m.is_empty() { vec![&[][..]] } else { m.chunks(N).collect() };
        let (cts, seeds): (Vec<_>, Vec<_>) = blocks.into_iter().map(|c| self.encrypt_block_seeded(c)).unzip();
        EVec { len: m.len(), cts, seeds: Some(seeds), key_id: self.key_id, rk: 0 }
    }
    /// Shared-mask encryption: SK*N slots per block in SK+1 polynomials (part 0 = a, parts 1..=SK = b_i).
    /// Linear ops (add, sum) act part-wise exactly as for ordinary ciphertexts.
    pub fn encrypt_shared(&mut self, m: &[i64]) -> EVec {
        let mut cts = vec![];
        for chunk in m.chunks(SK * N) {
            let mut parts: Vec<Vec<Vec<u32>>> = vec![(0..ELL).map(|l| { let q = self.qs[l]; (0..N).map(|_| self.rng.below(q)).collect() }).collect()];
            for i in 0..SK {
                let lo = (i * N).min(chunk.len()); let hi = ((i + 1) * N).min(chunk.len());
                let pm = self.encode(&chunk[lo..hi]);
                let te: Vec<i64> = (0..N).map(|j| pm[j] + T as i64 * self.rng.cbd()).collect(); let te = self.lift_ntt(&te);
                parts.push((0..ELL).map(|l| { let q = self.qs[l]; let mut as_ = vec![0u32; N]; self.plans[l].mul_accumulate(&mut as_, &parts[0][l], &self.shared[i][l]);
                    (0..N).map(|j| ((te[l][j] as u64 + q as u64 - (as_[j] % q) as u64) % q as u64) as u32).collect() }).collect());
            }
            cts.push(parts);
        }
        EVec { len: m.len(), cts, seeds: None, key_id: self.key_id, rk: 0 }
    }
    /// Dot product of two shared-mask vectors. Output (one block): parts [aa', d_1..d_SK, e_1..e_SK] where block i
    /// decrypts as d_i + e_i s_i + (aa') s_i^2; slots of all blocks sum to <x, y>. The aa' term is shared by all i.
    pub fn dot_shared(&self, x: &EVec, y: &EVec) -> EVec {
        std_form!(x); std_form!(y);
        #[inline(always)] fn mont(x: u64, q: u32, qn: u32) -> u64 { let m = (x as u32).wrapping_mul(qn); (x + m as u64 * q as u64) >> 32 }
        let np = 1 + 2 * SK;
        let mut f: Vec<Vec<Vec<u64>>> = (0..np).map(|_| (0..ELL).map(|_| vec![0u64; N]).collect()).collect();
        for (a, b) in x.cts.iter().zip(&y.cts) { for l in 0..ELL {
            let (q, qn) = (self.qs[l], self.qinv_neg[l]); let qq = q as u64;
            let (aa, ab) = (&a[0][l][..N], &b[0][l][..N]);
            { let o = &mut f[0][l][..N]; for t in 0..N { o[t] += mont(aa[t] as u64 * ab[t] as u64, q, qn); } }
            for i in 0..SK {
                let (bi, bj) = (&a[i + 1][l][..N], &b[i + 1][l][..N]);
                let (lo, hi) = f.split_at_mut(1 + SK); let (od, oe) = (&mut lo[1 + i][l][..N], &mut hi[i][l][..N]);
                for t in 0..N {
                    let (u0, u1, v0, v1) = (bi[t] as u64, aa[t] as u64, bj[t] as u64, ab[t] as u64);
                    let su = u0 + u1; let su = if su >= qq { su - qq } else { su }; let sv = v0 + v1; let sv = if sv >= qq { sv - qq } else { sv };
                    od[t] += mont(u0 * v0, q, qn); oe[t] += mont(su * sv, q, qn); // Karatsuba middle: subtract d and aa' at the end
                }
            }
        } }
        let mut out: Vec<Vec<Vec<u32>>> = (0..np).map(|_| vec![]).collect();
        for l in 0..ELL {
            let qq = self.qs[l] as u64; let r = self.r_mod[l];
            let v0: Vec<u64> = f[0][l].iter().map(|z| z % qq).collect();
            out[0].push(v0.iter().map(|&z| (z * r % qq) as u32).collect());
            for i in 0..SK {
                let d: Vec<u64> = f[1 + i][l].iter().map(|z| z % qq).collect();
                let e: Vec<u64> = f[1 + SK + i][l].iter().zip(&d).zip(&v0).map(|((z, a), b)| (z % qq + 2 * qq - a - b) % qq).collect();
                out[1 + i].push(d.iter().map(|&z| (z * r % qq) as u32).collect()); out[1 + SK + i].push(e.iter().map(|&z| (z * r % qq) as u32).collect());
            }
        }
        EVec { len: SK * N, cts: vec![out], seeds: None, key_id: 0, rk: 0 }
    }
    /// Decrypt a dot_shared result and sum all slots (centered mod t).
    pub fn decrypt_total_dot_shared(&self, v: &EVec) -> i64 {
        let ct = &v.cts[0]; let mut tot: i64 = 0;
        for i in 0..SK {
            let blk = vec![ct[1 + i].clone(), ct[1 + SK + i].clone(), ct[0].clone()];
            let sk = &self.shared[i];
            let s2: Vec<Vec<u32>> = (0..ELL).map(|l| { let mut o = vec![0u32; N]; self.plans[l].mul_accumulate(&mut o, &sk[l], &sk[l]); for z in o.iter_mut() { *z %= self.qs[l] } o }).collect();
            let tmp = Ctx { qs: self.qs, plans: self.plans.clone(), tplan: self.tplan.clone(), qinv_neg: self.qinv_neg, r_mod: self.r_mod, r2_mont: self.r2_mont,
                s: sk.clone(), s2: vec![], spow: vec![vec![], sk.clone(), s2], shared: vec![], rng: Rng::new(), sk_coeffs: vec![], key_id: self.key_id };
            tot += tmp.decrypt_block(&blk).iter().sum::<i64>();
        }
        let r = tot.rem_euclid(T as i64); if r > T as i64 / 2 { r - T as i64 } else { r }
    }
    pub fn decrypt_shared(&self, v: &EVec) -> Vec<i64> {
        let mut out = vec![];
        for ct in &v.cts { for i in 0..SK {
            let one = vec![ct[i + 1].clone(), ct[0].clone()];
            // b_i + a s_i: decrypt as ordinary (c0 = b_i, c1 = a) under secret s_i
            let d = self.decrypt_block_with(&one, &self.shared[i]); for x in d { if out.len() < v.len { out.push(x) } } } }
        out
    }
    fn decrypt_block_with(&self, ct: &Vec<Vec<Vec<u32>>>, sk: &Vec<Vec<u32>>) -> Vec<i64> {
        let tmp = Ctx { qs: self.qs, plans: self.plans.clone(), tplan: self.tplan.clone(), qinv_neg: self.qinv_neg, r_mod: self.r_mod, r2_mont: self.r2_mont,
            s: sk.clone(), s2: vec![], spow: vec![vec![], sk.clone()], shared: vec![], rng: Rng::new(), sk_coeffs: vec![], key_id: self.key_id };
        tmp.decrypt_block(ct)
    }
    /// Decrypt one ciphertext to slot values.
    fn decrypt_block(&self, ct: &Vec<Vec<Vec<u32>>>) -> Vec<i64> {
        // per limb: v = c0 + c1 s (+ c2 s^2) in NTT form, then coefficients.
        let mut limbs: Vec<Vec<u32>> = vec![];
        for l in 0..ELL {
            let q = self.qs[l]; let mut v = ct[0][l].clone();
            let _ = q; for k in 1..ct.len() { self.plans[l].mul_accumulate(&mut v, &ct[k][l], &self.spow[k][l]); } // tfhe-ntt keeps values < q
            self.plans[l].inv(&mut v); self.plans[l].normalize(&mut v); limbs.push(v);
        }
        // Garner mixed-radix reconstruction (any ELL, u64 only): x = v0 + v1 q0 + v2 q0 q1 + ..., 0 <= v_i < q_i.
        // Centering: compare digits (most significant first) with those of floor(Q/2) = digits of (Q-1)/2.
        // Then x mod t = sum v_i * prod_{j<i} q_j (mod t), minus Q mod t if x > Q/2.
        let q: Vec<u64> = self.qs.iter().map(|&x| x as u64).collect(); let t = T as u64;
        // inv[i][j] = q_j^{-1} mod q_i for j < i
        let inv: Vec<Vec<u64>> = (0..ELL).map(|i| (0..i).map(|j| powmod(q[j] % q[i], q[i] - 2, q[i])).collect()).collect();
        let pref_t: Vec<u64> = (0..ELL).map(|i| q[..i].iter().fold(1u64, |a, &b| a * (b % t) % t)).collect();
        let q_mod_t = q.iter().fold(1u64, |a, &b| a * (b % t) % t);
        let garner = |r: &[u64; ELL]| -> [u64; ELL] { let mut v = [0u64; ELL]; // r[i] < q[i]
            for i in 0..ELL { let mut x = r[i];
                for j in 0..i { let vj = if v[j] >= q[i] { v[j] - q[i] } else { v[j] }; // v[j] < q[j] < 2 q[i]
                    x = x + q[i] - vj; if x >= q[i] { x -= q[i] } x = x * inv[i][j] % q[i]; }
                v[i] = x; } v };
        // digits of (Q-1)/2: Q is odd, so (Q-1)/2 has mixed-radix digits ((q_i - 1)/2) ... compute via residues of (Q-1)/2.
        // (Q-1)/2 mod q_i = (Q - 1) * 2^{-1} mod q_i = (-1) * inv2 mod q_i = (q_i - 1)/2.
        let half: [u64; ELL] = garner(&core::array::from_fn(|i| (q[i] - 1) / 2));
        let coeffs: Vec<u32> = (0..N).map(|jx| {
            let r: [u64; ELL] = core::array::from_fn(|i| limbs[i][jx] as u64);
            let v = garner(&r);
            let mut gt = false; for i in (0..ELL).rev() { if v[i] != half[i] { gt = v[i] > half[i]; break; } }
            let mut m = 0u64; for i in 0..ELL { m = (m + v[i] % t * pref_t[i]) % t; }
            if gt { m = (m + t - q_mod_t) % t; }
            m as u32
        }).collect();
        self.decode(&coeffs)
    }
    pub fn decrypt(&self, v: &EVec) -> Vec<i64> {
        std_form!(v);
        let mut out = Vec::with_capacity(v.len);
        for ct in &v.cts { let d = self.decrypt_block(ct); for x in d { if out.len() < v.len { out.push(x) } } }
        out
    }
    /// Decrypt and sum all slots (client-side slot-sum for `sum`/`dot` results), centered mod t.
    pub fn decrypt_total(&self, v: &EVec) -> i64 {
        std_form!(v);
        let mut s: i64 = 0; for ct in &v.cts { for x in self.decrypt_block(ct) { s += x } }
        let r = s.rem_euclid(T as i64); if r > T as i64 / 2 { r - T as i64 } else { r }
    }

    // ---------------- server-side operations (no key) ----------------
    pub fn add(&self, x: &EVec, y: &EVec) -> EVec {
        if x.rk != y.rk { std_form!(x); std_form!(y); return self.add(x, y) }
        let rk = x.rk;
        let cts = x.cts.iter().zip(&y.cts).map(|(a, b)| { let parts = a.len().max(b.len());
            (0..parts).map(|p| (0..ELL).map(|l| { let q = self.qs[l];
                match (a.get(p), b.get(p)) {
                    (Some(u), Some(v)) => u[l].iter().zip(&v[l]).map(|(&u, &v)| { let s = u + v; if s >= q { s - q } else { s } }).collect(),
                    (Some(u), None) => u[l].clone(), (None, Some(v)) => v[l].clone(), _ => unreachable!() } }).collect()).collect() }).collect();
        EVec { len: x.len, cts, seeds: None, key_id: 0, rk }
    }
    /// Elementwise product of two degree-1 vectors -> degree-2 vector (no relinearization; key holder decrypts with s^2).
    pub fn mul(&self, x: &EVec, y: &EVec) -> Option<EVec> {
        if x.cts.iter().chain(&y.cts).any(|c| c.len() != 2) { return None }
        if x.rk as u32 + y.rk as u32 >= 32 { std_form!(x); std_form!(y); return self.mul(x, y) }
        let rk = x.rk + y.rk + 1; // Montgomery products leave R^-1 per product: kept lazily
        let cts = x.cts.iter().zip(&y.cts).map(|(a, b)| {
            let mut o: Vec<Vec<Vec<u32>>> = (0..3).map(|_| Vec::with_capacity(ELL)).collect();
            for l in 0..ELL {
                let [r0, r1, r2] = mul_row(&a[0][l][..N], &a[1][l][..N], &b[0][l][..N], &b[1][l][..N], self.qs[l], self.qinv_neg[l]);
                o[0].push(r0); o[1].push(r1); o[2].push(r2);
            }
            o }).collect();
        Some(EVec { len: x.len, cts, seeds: None, key_id: 0, rk })
    }
    /// Product of ciphertexts of any degrees (schoolbook tensor; degree adds). No relinearization:
    /// the key holder decrypts with powers of s. Correct while total noise < Q/2 (degree <= ~3 at ell = 3).
    pub fn mul_any(&self, x: &EVec, y: &EVec) -> EVec {
        if x.rk as u32 + y.rk as u32 >= 32 { std_form!(x); std_form!(y); return self.mul_any(x, y) }
        let rk = x.rk + y.rk + 1;
        #[inline(always)] fn mont(x: u64, q: u32, qn: u32) -> u64 { let m = (x as u32).wrapping_mul(qn); (x + m as u64 * q as u64) >> 32 }
        let maxd = x.cts.iter().map(|c| c.len()).max().unwrap_or(2) + y.cts.iter().map(|c| c.len()).max().unwrap_or(2) - 1;
        let mut acc: Vec<Vec<u64>> = (0..maxd).map(|_| vec![0u64; N]).collect();
        let cts = x.cts.iter().zip(&y.cts).map(|(a, b)| {
            let (da, db) = (a.len(), b.len()); let dout = da + db - 1; // callers keep dout <= MAX_PARTS, so min(da, db) <= 7 and z < 12q below
            let mut o: Vec<Vec<Vec<u32>>> = (0..dout).map(|_| (0..ELL).map(|_| vec![0u32; N]).collect()).collect();
            for l in 0..ELL {
                let (q, qn) = (self.qs[l], self.qinv_neg[l]); let qq = q as u64;
                for k in 0..dout { acc[k].iter_mut().for_each(|z| *z = 0); }
                for i in 0..da { for j in 0..db { let (u, v, w) = (&a[i][l][..N], &b[j][l][..N], &mut acc[i + j][..N]);
                    for t in 0..N { w[t] += mont(u[t] as u64 * v[t] as u64, q, qn); } } }
                for k in 0..dout { let (src, dst) = (&acc[k][..N], &mut o[k][l][..N]);
                    for t in 0..N { let mut z = src[t]; // < 2q * min(da, db) <= 16q for degrees used here
                        z = if z >= 8 * qq { z - 8 * qq } else { z }; z = if z >= 4 * qq { z - 4 * qq } else { z };
                        z = if z >= 2 * qq { z - 2 * qq } else { z }; z = if z >= qq { z - qq } else { z };
                        dst[t] = z as u32; } }
            }
            o }).collect();
        EVec { len: x.len, cts, seeds: None, key_id: 0, rk }
    }
    /// Multiply by a plaintext vector (slotwise). Works for any degree.
    pub fn mul_plain(&self, x: &EVec, p: &[i64]) -> EVec {
        let cts = x.cts.iter().enumerate().map(|(k, ct)| {
            let lo = k * N; let block: Vec<i64> = (lo..(lo + N).min(p.len()).min(x.len)).map(|i| p[i]).collect();
            let pt = self.lift_ntt(&self.encode(&block));
            ct.iter().map(|part| (0..ELL).map(|l| { let mut o = vec![0u32; N]; self.plans[l].mul_accumulate(&mut o, &part[l], &pt[l]); let q = self.qs[l]; for z in o.iter_mut() { *z %= q } o }).collect()).collect()
        }).collect();
        EVec { len: x.len, cts, seeds: None, key_id: 0, rk: x.rk }
    }
    /// Encode a plaintext vector once (NTT form per block and limb) for reuse across many plain ops.
    pub fn encode_plain(&self, p: &[i64]) -> PVec {
        let blocks: Vec<&[i64]> = if p.is_empty() { vec![&[][..]] } else { p.chunks(N).collect() };
        PVec { len: p.len(), blocks: blocks.into_iter().map(|b| self.lift_ntt(&self.encode(b))).collect() }
    }
    /// x * p for an encoded plaintext of the same length (padding slots stay 0). Any degree.
    pub fn mul_plain_enc(&self, x: &EVec, p: &PVec) -> Option<EVec> {
        if p.len != x.len || p.blocks.len() != x.cts.len() { return None }
        let cts = x.cts.iter().zip(&p.blocks).map(|(ct, pt)| ct.iter().map(|part| (0..ELL).map(|l| {
            let mut o = vec![0u32; N]; self.plans[l].mul_accumulate(&mut o, &part[l], &pt[l]); o }).collect()).collect()).collect();
        Some(EVec { len: x.len, cts, seeds: None, key_id: 0, rk: x.rk })
    }
    /// x + p for an encoded plaintext of the same length. Any degree (adds to part 0).
    pub fn add_plain_enc(&self, x: &EVec, p: &PVec) -> Option<EVec> {
        std_form!(x);
        if p.len != x.len || p.blocks.len() != x.cts.len() { return None }
        let cts = x.cts.iter().zip(&p.blocks).map(|(ct, pt)| { let mut c = ct.clone();
            for l in 0..ELL { let q = self.qs[l]; for (z, &v) in c[0][l].iter_mut().zip(&pt[l]) { let s = *z + v; *z = if s >= q { s - q } else { s } } } c }).collect();
        Some(EVec { len: x.len, cts, seeds: None, key_id: 0, rk: 0 })
    }
    /// Multiply every slot by a constant c (the constant polynomial c: scale all coefficients). Any degree.
    pub fn mul_scalar(&self, x: &EVec, c: i64) -> EVec {
        let c = Self::reduce_t(c);
        let cts = x.cts.iter().map(|ct| ct.iter().map(|part| (0..ELL).map(|l| { let q = self.qs[l] as u64; let cm = c.rem_euclid(q as i64) as u64; let sh = (cm << 32) / q; // Shoup
            affine_row(&part[l], cm as u32, sh as u32, 0, q as u32) }).collect()).collect()).collect();
        EVec { len: x.len, cts, seeds: None, key_id: 0, rk: x.rk }
    }
    /// Fused a*x + b with scalar a, b: one pass, Shoup multiply; b added to c0 only.
    pub fn affine_scalar(&self, x: &EVec, a: i64, b: i64) -> EVec {
        std_form!(x);
        let (a, b) = (Self::reduce_t(a), Self::reduce_t(b));
        let cts = x.cts.iter().enumerate().map(|(k, ct)| { let pc = self.partial_const(x.len, k, b);
          let mut out: Vec<Vec<Vec<u32>>> = ct.iter().enumerate().map(|(pi, part)| (0..ELL).map(|l| {
            let q = self.qs[l] as u64; let am = a.rem_euclid(q as i64) as u64; let sh = (am << 32) / q;
            let bm = if pi == 0 && pc.is_none() { b.rem_euclid(q as i64) as u64 } else { 0 };
            affine_row(&part[l][..N], am as u32, sh as u32, bm as u32, q as u32) }).collect()).collect();
          if let Some(pt) = pc { for l in 0..ELL { let q = self.qs[l]; for (z, &v) in out[0][l].iter_mut().zip(&pt[l]) { let s = *z + v; *z = if s >= q { s - q } else { s } } } }
          out }).collect();
        EVec { len: x.len, cts, seeds: None, key_id: 0, rk: 0 }
    }
    /// Add a constant c to every slot (NTT of the constant polynomial c is c in every position).
    pub fn add_scalar(&self, x: &EVec, c: i64) -> EVec {
        std_form!(x);
        let c = Self::reduce_t(c);
        let cts = x.cts.iter().enumerate().map(|(k, ct)| { let mut ct = ct.clone(); let pc = self.partial_const(x.len, k, c);
            for l in 0..ELL { let q = self.qs[l];
                match &pc { None => { let cm = c.rem_euclid(q as i64) as u32; for z in ct[0][l].iter_mut() { let s = *z + cm; *z = if s >= q { s - q } else { s } } }
                            Some(pt) => for (z, &v) in ct[0][l].iter_mut().zip(&pt[l]) { let s = *z + v; *z = if s >= q { s - q } else { s } } } } ct }).collect();
        EVec { len: x.len, cts, seeds: None, key_id: 0, rk: 0 }
    }
    /// Add a plaintext vector (slotwise) to c0.
    pub fn add_plain(&self, x: &EVec, p: &[i64]) -> EVec {
        std_form!(x);
        let cts = x.cts.iter().enumerate().map(|(k, ct)| {
            let lo = k * N; let block: Vec<i64> = (lo..(lo + N).min(p.len()).min(x.len)).map(|i| p[i]).collect();
            let pt = self.lift_ntt(&self.encode(&block));
            let mut c = ct.clone(); for l in 0..ELL { let q = self.qs[l]; for (z, &v) in c[0][l].iter_mut().zip(&pt[l]) { let s = *z + v; *z = if s >= q { s - q } else { s } } } c
        }).collect();
        EVec { len: x.len, cts, seeds: None, key_id: 0, rk: 0 }
    }
    /// Sum of all elements, as one ciphertext whose *slots* sum to the answer (client finishes with decrypt_total).
    pub fn sum(&self, x: &EVec) -> EVec {
        let deg = x.cts.iter().map(|c| c.len()).max().unwrap_or(2);
        let mut acc: Vec<Vec<Vec<u64>>> = (0..deg).map(|_| (0..ELL).map(|_| vec![0u64; N]).collect()).collect();
        // part/limb-outer order keeps one accumulator (8 * N = 128 KiB) in L2 while streaming all blocks
        for p in 0..deg { for l in 0..ELL { let o = &mut acc[p][l][..N];
            for ct in &x.cts { if let Some(part) = ct.get(p) { let s = &part[l][..N]; for i in 0..N { o[i] += s[i] as u64 } } } } }
        // Division-free finish: z < nblocks * q < q * 2^32, so mont(z) = z R^-1 and mont(mont(z) * R^2) = z mod q.
        assert!(x.cts.len() < (1usize << 32));
        #[inline(always)] fn mont(x: u64, q: u32, qn: u32) -> u64 { let m = (x as u32).wrapping_mul(qn); (x + m as u64 * q as u64) >> 32 }
        let ct = acc.into_iter().map(|part| part.into_iter().enumerate().map(|(l, v)| { let (q, qn) = (self.qs[l], self.qinv_neg[l]); let qq = q as u64; let r2 = self.r2_mont[l] % qq;
            let red = |z: u64| { let m = mont(z, q, qn); if m >= qq { m - qq } else { m } };
            v.into_iter().map(|z| red(red(z) * r2) as u32).collect() }).collect()).collect();
        EVec { len: N, cts: vec![ct], seeds: None, key_id: 0, rk: x.rk }
    }
    /// <x, y>: fused Karatsuba tensor, Montgomery products, lazy u64 accumulators. Returns one degree-2
    /// ciphertext whose slots sum to the dot product (no relinearization; client decrypts with s^2).
    pub fn dot(&self, x: &EVec, y: &EVec) -> EVec {
        std_form!(x); std_form!(y);
        #[inline(always)] fn mont(x: u64, q: u32, qn: u32) -> u64 { let m = (x as u32).wrapping_mul(qn); (x + m as u64 * q as u64) >> 32 }
        let mut f: Vec<Vec<Vec<u64>>> = (0..3).map(|_| (0..ELL).map(|_| vec![0u64; N]).collect()).collect();
        // limb-outer order: one limb's three u64 accumulators (3 * 8 * N = 384 KiB) stay in L2 across all blocks
        for l in 0..ELL {
            for (a, b) in x.cts.iter().zip(&y.cts) {
                let (q, qn) = (self.qs[l], self.qinv_neg[l]); let qq = q as u64;
                let (a0, a1, b0, b1) = (&a[0][l][..], &a[1][l][..], &b[0][l][..], &b[1][l][..]);
                let (lo, rest) = f.split_at_mut(1); let (mid, hi) = rest.split_at_mut(1);
                let (o0, o1, o2) = (&mut lo[0][l][..], &mut mid[0][l][..], &mut hi[0][l][..]);
                let _ = (qq, mont as fn(u64, u32, u32) -> u64);
                dot_row(a0, a1, b0, b1, o0, o1, o2, q, qn);
            }
        }
        // Finish: reduce, Karatsuba middle term, remove Montgomery factor (multiply by R = 2^32 mod q).
        let mut out: Vec<Vec<Vec<u32>>> = (0..3).map(|_| vec![]).collect();
        // Division-free finish. Each accumulator holds z = (sum of products) * R^-1 (Montgomery products) and
        // z < nblocks * 1.5q < q * 2^32, so m = mont(z) = (sum) * R^-2 mod q. Then mont(m * R^3) = (sum) mod q.
        assert!(x.cts.len() < (1usize << 31));
        for l in 0..ELL {
            let (q, qn) = (self.qs[l], self.qinv_neg[l]); let qq = q as u64; let r = self.r_mod[l];
            let r3 = r * r % qq * r % qq;
            let red = |z: u64| { let m = mont(z, q, qn); if m >= qq { m - qq } else { m } };
            let (mut o0, mut o1, mut o2) = (Vec::with_capacity(N), Vec::with_capacity(N), Vec::with_capacity(N));
            for i in 0..N {
                let (m0, m1, m2) = (red(f[0][l][i]), red(f[1][l][i]), red(f[2][l][i]));
                let d = m1 + 2 * qq - m0 - m2; let d = if d >= qq { d - qq } else { d }; let d = if d >= qq { d - qq } else { d };
                o0.push(red(m0 * r3) as u32); o1.push(red(d * r3) as u32); o2.push(red(m2 * r3) as u32);
            }
            out[0].push(o0); out[1].push(o1); out[2].push(o2);
        }
        EVec { len: N, cts: vec![out], seeds: None, key_id: 0, rk: 0 }
    }
}

// ---------------- dot inner kernel (scalar + AVX2) ----------------
#[inline(always)] fn mont_s(x: u64, q: u32, qn: u32) -> u64 { let m = (x as u32).wrapping_mul(qn); (x + m as u64 * q as u64) >> 32 }
/// o0 += a0*b0, o2 += a1*b1, o1 += (a0+a1)(b0+b1), all as Montgomery products (< 1.5q each), lazily accumulated.
fn dot_row_scalar(a0: &[u32], a1: &[u32], b0: &[u32], b1: &[u32], o0: &mut [u64], o1: &mut [u64], o2: &mut [u64], q: u32, qn: u32) {
    let qq = q as u64;
    for i in 0..a0.len() {
        let (x0, x1, y0, y1) = (a0[i] as u64, a1[i] as u64, b0[i] as u64, b1[i] as u64);
        let (sx, sy) = (x0 + x1, y0 + y1); let sx = if sx >= qq { sx - qq } else { sx }; let sy = if sy >= qq { sy - qq } else { sy };
        o0[i] += mont_s(x0 * y0, q, qn); o2[i] += mont_s(x1 * y1, q, qn); o1[i] += mont_s(sx * sy, q, qn);
    }
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn dot_row_avx2(a0: &[u32], a1: &[u32], b0: &[u32], b1: &[u32], o0: &mut [u64], o1: &mut [u64], o2: &mut [u64], q: u32, qn: u32) {
    use std::arch::x86_64::*;
    let n = a0.len(); assert!(a1.len() == n && b0.len() == n && b1.len() == n && o0.len() == n && o1.len() == n && o2.len() == n);
    let qv = _mm256_set1_epi64x(q as i64); let qnv = _mm256_set1_epi64x(qn as i64);
    macro_rules! ld { ($p:expr, $i:expr) => { _mm256_cvtepu32_epi64(_mm_loadu_si128($p.as_ptr().add($i) as *const __m128i)) } }
    // values < 2^32 in 64-bit lanes, so the signed 64-bit compare is exact
    macro_rules! red { ($s:expr) => {{ let s = $s; _mm256_sub_epi64(s, _mm256_andnot_si256(_mm256_cmpgt_epi64(qv, s), qv)) }} }
    // Montgomery: p = a*b (< 2^62); m = low32(low32(p) * qn); (p + m q) >> 32   (mul_epu32 reads the low 32 bits of each lane)
    macro_rules! mont { ($a:expr, $b:expr) => {{ let p = _mm256_mul_epu32($a, $b); let m = _mm256_mul_epu32(p, qnv); _mm256_srli_epi64(_mm256_add_epi64(p, _mm256_mul_epu32(m, qv)), 32) }} }
    macro_rules! acc { ($o:expr, $i:expr, $v:expr) => {{ let ptr = $o.as_mut_ptr().add($i) as *mut __m256i; _mm256_storeu_si256(ptr, _mm256_add_epi64(_mm256_loadu_si256(ptr), $v)) }} }
    let mut i = 0;
    while i + 4 <= n {
        let (x0, x1, y0, y1) = (ld!(a0, i), ld!(a1, i), ld!(b0, i), ld!(b1, i));
        let sx = red!(_mm256_add_epi64(x0, x1)); let sy = red!(_mm256_add_epi64(y0, y1));
        acc!(o0, i, mont!(x0, y0)); acc!(o2, i, mont!(x1, y1)); acc!(o1, i, mont!(sx, sy));
        i += 4;
    }
    dot_row_scalar(&a0[i..], &a1[i..], &b0[i..], &b1[i..], &mut o0[i..], &mut o1[i..], &mut o2[i..], q, qn);
}
/// Degree-1 x degree-1 tensor, fully reduced: (o0, o1, o2) = (a0 b0, a0 b1 + a1 b0, a1 b1) mod q (r = R^2 mod q).
/// Karatsuba degree-1 x degree-1 product per coefficient, outputs times R^-1 (the caller tracks the factor).
/// Outputs are raw pointers to n = a0.len() writable u32 each (may be uninitialized capacity); all are written.
unsafe fn mul_row_scalar(a0: &[u32], a1: &[u32], b0: &[u32], b1: &[u32], o0: *mut u32, o1: *mut u32, o2: *mut u32, q: u32, qn: u32) {
    let qq = q as u64; let red = |m: u64| if m >= qq { m - qq } else { m };
    for i in 0..a0.len() {
        let (x0, x1, y0, y1) = (a0[i] as u64, a1[i] as u64, b0[i] as u64, b1[i] as u64);
        let sx = red(x0 + x1); let sy = red(y0 + y1);
        let p0 = red(mont_s(x0 * y0, q, qn)); let p2 = red(mont_s(x1 * y1, q, qn)); let pk = red(mont_s(sx * sy, q, qn));
        let p1 = red(red(pk + 2 * qq - p0 - p2));
        o0.add(i).write(p0 as u32); o1.add(i).write(p1 as u32); o2.add(i).write(p2 as u32);
    }
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[allow(dead_code)] // superseded by mul_row_avx2p; kept as a benchmark reference
unsafe fn mul_row_avx2(a0: &[u32], a1: &[u32], b0: &[u32], b1: &[u32], o0: &mut [u32], o1: &mut [u32], o2: &mut [u32], q: u32, qn: u32) {
    use std::arch::x86_64::*;
    let n = a0.len(); assert!(a1.len() == n && b0.len() == n && b1.len() == n && o0.len() == n && o1.len() == n && o2.len() == n);
    let qv = _mm256_set1_epi64x(q as i64); let qnv = _mm256_set1_epi64x(qn as i64);
    let q2 = _mm256_set1_epi64x(2 * q as i64);
    macro_rules! ld { ($p:expr, $i:expr) => { _mm256_cvtepu32_epi64(_mm_loadu_si128($p.as_ptr().add($i) as *const __m128i)) } }
    macro_rules! red { ($s:expr) => {{ let s = $s; _mm256_sub_epi64(s, _mm256_andnot_si256(_mm256_cmpgt_epi64(qv, s), qv)) }} }
    macro_rules! mont { ($a:expr, $b:expr) => {{ let p = _mm256_mul_epu32($a, $b); let m = _mm256_mul_epu32(p, qnv); _mm256_srli_epi64(_mm256_add_epi64(p, _mm256_mul_epu32(m, qv)), 32) }} }
    // pack the low 32 bits of four 64-bit lanes into 4 consecutive u32
    let pick = _mm256_setr_epi32(0, 2, 4, 6, 0, 2, 4, 6);
    macro_rules! st { ($o:expr, $i:expr, $v:expr) => {{ let w = _mm256_permutevar8x32_epi32($v, pick); _mm_storeu_si128($o.as_mut_ptr().add($i) as *mut __m128i, _mm256_castsi256_si128(w)) }} }
    let mut i = 0;
    while i + 4 <= n {
        let (x0, x1, y0, y1) = (ld!(a0, i), ld!(a1, i), ld!(b0, i), ld!(b1, i));
        let sx = red!(_mm256_add_epi64(x0, x1)); let sy = red!(_mm256_add_epi64(y0, y1));
        let p0 = red!(mont!(x0, y0)); let p2 = red!(mont!(x1, y1)); let pk = red!(mont!(sx, sy));
        let p1 = red!(red!(_mm256_sub_epi64(_mm256_add_epi64(pk, q2), _mm256_add_epi64(p0, p2))));
        st!(o0, i, p0); st!(o1, i, p1); st!(o2, i, p2);
        i += 4;
    }
    mul_row_scalar(&a0[i..], &a1[i..], &b0[i..], &b1[i..], o0[i..].as_mut_ptr(), o1[i..].as_mut_ptr(), o2[i..].as_mut_ptr(), q, qn);
}
/// Packed variant: 8 coefficients per 256-bit register. Additions and reductions run on 8 u32 lanes
/// (x mod q via min_epu32(x, x - q)); only the Montgomery multiplies split into even/odd 64-bit halves.
/// Saves the u32->u64 widening on load and the lane permute on store of `mul_row_avx2`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn mul_row_avx2p(a0: &[u32], a1: &[u32], b0: &[u32], b1: &[u32], o0: *mut u32, o1: *mut u32, o2: *mut u32, q: u32, qn: u32) {
    // Large rows go straight to memory with non-temporal stores (no read-for-ownership of the output),
    // when all outputs are 16-byte aligned (malloc's guarantee on x86-64; checked, else regular stores).
    let nt = a0.len() >= 4096 && [o0, o1, o2].iter().all(|p| (*p as usize) % 16 == 0);
    if nt { mul_row_avx2p_impl::<true>(a0, a1, b0, b1, o0, o1, o2, q, qn) } else { mul_row_avx2p_impl::<false>(a0, a1, b0, b1, o0, o1, o2, q, qn) }
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn mul_row_avx2p_impl<const NT: bool>(a0: &[u32], a1: &[u32], b0: &[u32], b1: &[u32], o0: *mut u32, o1: *mut u32, o2: *mut u32, q: u32, qn: u32) {
    use std::arch::x86_64::*;
    let n = a0.len(); assert!(a1.len() == n && b0.len() == n && b1.len() == n);
    let qv = _mm256_set1_epi32(q as i32); let qnv = _mm256_set1_epi32(qn as i32);
    macro_rules! ld { ($p:expr, $i:expr) => { _mm256_loadu_si256($p.as_ptr().add($i) as *const __m256i) } }
    macro_rules! sto { ($p:expr, $i:expr, $v:expr) => {{ let v = $v; if NT {
        _mm_stream_si128($p.add($i) as *mut __m128i, _mm256_castsi256_si128(v)); _mm_stream_si128($p.add($i + 4) as *mut __m128i, _mm256_extracti128_si256::<1>(v)); }
        else { _mm256_storeu_si256($p.add($i) as *mut __m256i, v) } }} }
    // x in [0, 2q) -> [0, q)
    macro_rules! red { ($x:expr) => {{ let x = $x; _mm256_min_epu32(x, _mm256_sub_epi32(x, qv)) }} }
    // (a - b) mod q for a, b in [0, q)
    macro_rules! subm { ($a:expr, $b:expr) => {{ let d = _mm256_sub_epi32($a, $b); _mm256_min_epu32(d, _mm256_add_epi32(d, qv)) }} }
    // Montgomery a*b*R^-1 on 64-bit lanes (uses the low u32 of each lane); result < 2q in the low half
    macro_rules! mont64 { ($a:expr, $b:expr) => {{ let p = _mm256_mul_epu32($a, $b); let m = _mm256_mul_epu32(p, qnv); _mm256_srli_epi64(_mm256_add_epi64(p, _mm256_mul_epu32(m, qv)), 32) }} }
    // 8-lane Montgomery: even lanes in place, odd lanes shifted down, recombined; result reduced to [0, q)
    macro_rules! mont8 { ($a:expr, $b:expr) => {{ let (a, b) = ($a, $b);
        let e = mont64!(a, b); let o = mont64!(_mm256_srli_epi64(a, 32), _mm256_srli_epi64(b, 32));
        red!(_mm256_or_si256(e, _mm256_slli_epi64(o, 32))) }} }
    let mut i = 0;
    while i + 8 <= n {
        let (x0, x1, y0, y1) = (ld!(a0, i), ld!(a1, i), ld!(b0, i), ld!(b1, i));
        let sx = red!(_mm256_add_epi32(x0, x1)); let sy = red!(_mm256_add_epi32(y0, y1));
        let p0 = mont8!(x0, y0); let p2 = mont8!(x1, y1); let pk = mont8!(sx, sy);
        sto!(o0, i, p0); sto!(o1, i, subm!(subm!(pk, p0), p2)); sto!(o2, i, p2);
        i += 8;
    }
    if NT { _mm_sfence() }
    mul_row_scalar(&a0[i..], &a1[i..], &b0[i..], &b1[i..], o0.add(i), o1.add(i), o2.add(i), q, qn);
}
/// out[i] = (z[i] * a + b) mod q with Shoup's precomputed sh = floor(a * 2^32 / q); a, b < q. Returns a Vec
/// built without zero-filling. AVX2: 8 u32 lanes; hi32(z * sh) via even/odd mul_epu32, the rest in wrapping
/// 32-bit arithmetic (exact because the true value z*a - hi*q lies in [0, 2q) and 2q < 2^32).
fn affine_row(z: &[u32], a: u32, sh: u32, b: u32, q: u32) -> Vec<u32> {
    let n = z.len(); let mut o: Vec<u32> = Vec::with_capacity(n); let p = o.as_mut_ptr();
    let scalar = |i: usize| { let x = z[i] as u64; let r = x * a as u64 - ((x * sh as u64) >> 32) * q as u64; let r = if r >= q as u64 { r - q as u64 } else { r } + b as u64; (if r >= q as u64 { r - q as u64 } else { r }) as u32 };
    let mut i = 0;
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx2") { i = unsafe { affine_row_avx2(z, a, sh, b, q, p) } }
    unsafe { while i < n { p.add(i).write(scalar(i)); i += 1 } o.set_len(n) }
    o
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn affine_row_avx2(z: &[u32], a: u32, sh: u32, b: u32, q: u32, p: *mut u32) -> usize {
    use std::arch::x86_64::*;
    let (av, shv, bv, qv) = (_mm256_set1_epi32(a as i32), _mm256_set1_epi32(sh as i32), _mm256_set1_epi32(b as i32), _mm256_set1_epi32(q as i32));
    let mut i = 0;
    while i + 8 <= z.len() {
        let x = _mm256_loadu_si256(z.as_ptr().add(i) as *const __m256i);
        let he = _mm256_srli_epi64(_mm256_mul_epu32(x, shv), 32);
        let ho = _mm256_mul_epu32(_mm256_srli_epi64(x, 32), shv);
        let hi = _mm256_blend_epi32(he, ho, 0b1010_1010);
        let r = _mm256_sub_epi32(_mm256_mullo_epi32(x, av), _mm256_mullo_epi32(hi, qv));
        let r = _mm256_min_epu32(r, _mm256_sub_epi32(r, qv));
        let r = _mm256_add_epi32(r, bv); let r = _mm256_min_epu32(r, _mm256_sub_epi32(r, qv));
        _mm256_storeu_si256(p.add(i) as *mut __m256i, r); i += 8;
    }
    i
}
/// Writes n = a0.len() values to each output; returns three Vecs built without zero-filling.
fn mul_row(a0: &[u32], a1: &[u32], b0: &[u32], b1: &[u32], q: u32, qn: u32) -> [Vec<u32>; 3] {
    let n = a0.len(); assert!(a1.len() == n && b0.len() == n && b1.len() == n);
    let mut o: [Vec<u32>; 3] = core::array::from_fn(|_| Vec::with_capacity(n));
    let (p0, p1, p2) = (o[0].as_mut_ptr(), o[1].as_mut_ptr(), o[2].as_mut_ptr());
    unsafe {
        #[cfg(target_arch = "x86_64")]
        let done = if std::is_x86_feature_detected!("avx2") { mul_row_avx2p(a0, a1, b0, b1, p0, p1, p2, q, qn); true } else { false };
        #[cfg(not(target_arch = "x86_64"))]
        let done = false;
        if !done { mul_row_scalar(a0, a1, b0, b1, p0, p1, p2, q, qn) }
        for v in o.iter_mut() { v.set_len(n) } // every element was written by the kernel
    }
    o
}
fn dot_row(a0: &[u32], a1: &[u32], b0: &[u32], b1: &[u32], o0: &mut [u64], o1: &mut [u64], o2: &mut [u64], q: u32, qn: u32) {
    #[cfg(target_arch = "x86_64")]
    { if std::is_x86_feature_detected!("avx2") { return unsafe { dot_row_avx2(a0, a1, b0, b1, o0, o1, o2, q, qn) } } }
    dot_row_scalar(a0, a1, b0, b1, o0, o1, o2, q, qn)
}
#[cfg(test)]
mod dot_simd {
    #[test] fn avx2_matches_scalar() {
        let c = super::Ctx::new(); let n = 1003; let mut st = super::chacha::Stream::new([9; 32], [0; 12]);
        for l in 0..super::ELL { let q = c.qs[l]; let qn = c.qinv_neg[l];
            let v: Vec<Vec<u32>> = (0..4).map(|k| (0..n).map(|i| if i < 4 { [0, q - 1, q - 1, 1][(i + k) % 4] } else { st.below(q) }).collect()).collect();
            let init: Vec<u64> = (0..n).map(|i| (i as u64) * 1_000_003).collect();
            let (mut s0, mut s1, mut s2) = (init.clone(), init.clone(), init.clone()); let (mut v0, mut v1, mut v2) = (init.clone(), init.clone(), init.clone());
            super::dot_row_scalar(&v[0], &v[1], &v[2], &v[3], &mut s0, &mut s1, &mut s2, q, qn);
            super::dot_row(&v[0], &v[1], &v[2], &v[3], &mut v0, &mut v1, &mut v2, q, qn);
            assert_eq!((s0, s1, s2), (v0, v1, v2));
            let z = vec![0u32; n];
            let (mut m0, mut m1, mut m2) = (z.clone(), z.clone(), z);
            unsafe { super::mul_row_scalar(&v[0], &v[1], &v[2], &v[3], m0.as_mut_ptr(), m1.as_mut_ptr(), m2.as_mut_ptr(), q, qn) }
            let [w0, w1, w2] = super::mul_row(&v[0], &v[1], &v[2], &v[3], q, qn);
            assert_eq!((m0, m1, m2), (w0, w1, w2)); }
    }
}

// ---------------- serialization ----------------
// Format (little-endian): magic "BGV2", T u32, ELL u32, N u32, len u64, nblocks u64, key id u64,
// then per block: nparts u32, then nparts * ELL * N u32 coefficients (NTT form).
const MAGIC: &[u8; 4] = b"BGV2";
impl EVec {
    pub fn to_bytes(&self) -> Vec<u8> {
        if let Some(n) = self.normalized() { return n.to_bytes() }
        let mut o = Vec::with_capacity(32 + self.cts.iter().map(|c| 4 + c.len() * ELL * N * 4).sum::<usize>());
        o.extend_from_slice(MAGIC); for v in [T, ELL as u32, N as u32] { o.extend_from_slice(&v.to_le_bytes()) }
        o.extend_from_slice(&(self.len as u64).to_le_bytes()); o.extend_from_slice(&(self.cts.len() as u64).to_le_bytes()); o.extend_from_slice(&self.key_id.to_le_bytes());
        for ct in &self.cts { o.extend_from_slice(&(ct.len() as u32).to_le_bytes());
            for part in ct { for limb in part { for &z in limb { o.extend_from_slice(&z.to_le_bytes()) } } } }
        o
    }
    /// Compact form for fresh ciphertexts: magic "BGS1", header as BGV1, then per block a 32-byte seed and c0.
    pub fn to_bytes_seeded(&self) -> Option<Vec<u8>> {
        let seeds = self.seeds.as_ref()?;
        let mut o = Vec::with_capacity(32 + self.cts.len() * (32 + ELL * N * 4));
        o.extend_from_slice(b"BGS2"); for v in [T, ELL as u32, N as u32] { o.extend_from_slice(&v.to_le_bytes()) }
        o.extend_from_slice(&(self.len as u64).to_le_bytes()); o.extend_from_slice(&(self.cts.len() as u64).to_le_bytes()); o.extend_from_slice(&self.key_id.to_le_bytes());
        for (ct, sd) in self.cts.iter().zip(seeds) { o.extend_from_slice(sd); for limb in &ct[0] { for &z in limb { o.extend_from_slice(&z.to_le_bytes()) } } }
        Some(o)
    }
    /// Parses and validates (parameters must match this build; coefficients must be < q).
    pub fn from_bytes_seeded(b: &[u8], ctx: &Ctx) -> Option<EVec> {
        let rd4 = |i: usize| -> Option<u32> { Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?)) };
        let rd8 = |i: usize| -> Option<u64> { Some(u64::from_le_bytes(b.get(i..i + 8)?.try_into().ok()?)) };
        if b.get(0..4)? != b"BGS2" || rd4(4)? != T || rd4(8)? as usize != ELL || rd4(12)? as usize != N { return None }
        let len = rd8(16)? as usize; let nb = rd8(24)? as usize; let key_id = rd8(32)?; let mut pos = 40;
        if nb == 0 || nb > (1 << 20) || len > nb * N || b.len() != 40 + nb * (32 + ELL * N * 4) { return None }
        let mut cts = Vec::with_capacity(nb); let mut seeds = Vec::with_capacity(nb);
        for _ in 0..nb {
            let seed: [u8; 32] = b.get(pos..pos + 32)?.try_into().ok()?; pos += 32;
            let need = ELL * N * 4; let body = b.get(pos..pos + need)?; pos += need;
            let mut it = body.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap()));
            let mut c0 = Vec::with_capacity(ELL);
            for l in 0..ELL { let limb: Vec<u32> = (&mut it).take(N).collect(); if limb.iter().any(|&z| z >= ctx.qs[l]) { return None } c0.push(limb) }
            cts.push(vec![c0, ctx.expand_mask(&seed)]); seeds.push(seed);
        }
        if pos != b.len() { return None }
        Some(EVec { len, cts, seeds: Some(seeds), key_id, rk: 0 })
    }
    pub fn from_bytes(b: &[u8], qs: &[u32; ELL]) -> Option<EVec> {
        let rd4 = |i: usize| -> Option<u32> { Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?)) };
        let rd8 = |i: usize| -> Option<u64> { Some(u64::from_le_bytes(b.get(i..i + 8)?.try_into().ok()?)) };
        if b.get(0..4)? != MAGIC || rd4(4)? != T || rd4(8)? as usize != ELL || rd4(12)? as usize != N { return None }
        let len = rd8(16)? as usize; let nb = rd8(24)? as usize; let key_id = rd8(32)?; let mut pos = 40;
        if nb == 0 || nb > (1 << 20) || len > nb * N * SK || b.len() < 40 + nb * (4 + 2 * ELL * N * 4) { return None }
        let mut cts = Vec::with_capacity(nb);
        for _ in 0..nb {
            let np = rd4(pos)? as usize; pos += 4; if np < 2 || np > Ctx::MAX_PARTS { return None }
            let need = np * ELL * N * 4; let body = b.get(pos..pos + need)?; pos += need;
            let mut it = body.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap()));
            let mut ct = Vec::with_capacity(np);
            for _ in 0..np { let mut part = Vec::with_capacity(ELL);
                for l in 0..ELL { let limb: Vec<u32> = (&mut it).take(N).collect(); if limb.iter().any(|&z| z >= qs[l]) { return None } part.push(limb) }
                ct.push(part) }
            cts.push(ct);
        }
        if pos != b.len() { return None }
        Some(EVec { len, cts, seeds: None, key_id, rk: 0 })
    }
}

// ---------------- C ABI ----------------
// Every entry point: null-safe slices, operand checks, and panics caught (never unwind into C / Node).
unsafe fn sl<'a, X>(p: *const X, len: usize) -> &'a [X] { if p.is_null() || len == 0 { &[] } else { std::slice::from_raw_parts(p, len) } }
fn guard<R>(fail: R, f: impl FnOnce() -> R) -> R { std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(fail) }
fn boxed(v: Option<EVec>) -> *mut EVec { match v { Some(v) => Box::into_raw(Box::new(v)), None => std::ptr::null_mut() } }
/// Results of server-side ops are under the same key as their (first) operand.
fn with_id(id: u64, v: Option<EVec>) -> *mut EVec { boxed(v.map(|mut v| { v.key_id = id; v })) }
fn parts(v: &EVec) -> usize { v.cts.iter().map(|c| c.len()).max().unwrap_or(0) }
/// Two operands of an elementwise op must have the same length (padding stays zero) and block count.
fn same_shape(x: &EVec, y: &EVec) -> bool { x.len == y.len && x.cts.len() == y.cts.len() && x.key_id == y.key_id }
#[no_mangle] pub extern "C" fn bgv_new() -> *mut Ctx { guard(std::ptr::null_mut(), || Box::into_raw(Box::new(Ctx::new()))) }
/// Build parameters (for the planner's noise model): plaintext modulus and number of limbs.
#[no_mangle] pub extern "C" fn bgv_param_t() -> u32 { T }
#[no_mangle] pub extern "C" fn bgv_param_ell() -> u32 { ELL as u32 }
/// Import a key exported by bgv_export_key; null if invalid or for different parameters.
#[no_mangle] pub unsafe extern "C" fn bgv_new_from_key(p: *const u8, len: usize) -> *mut Ctx {
    let b = sl(p, len); guard(std::ptr::null_mut(), || match Ctx::import_key(b) { Some(c) => Box::into_raw(Box::new(c)), None => std::ptr::null_mut() }) }
/// Export the secret key (free with bgv_free_bytes). KEEP SECRET.
#[no_mangle] pub unsafe extern "C" fn bgv_export_key(c: *const Ctx, out_len: *mut usize) -> *mut u8 {
    if c.is_null() || out_len.is_null() { return std::ptr::null_mut() } let b = (*c).export_key().into_boxed_slice(); *out_len = b.len(); Box::into_raw(b) as *mut u8 }
/// The RNS moduli: the ELL largest NTT-friendly primes below 2^31 (fixed by the build).
pub fn moduli() -> [u32; ELL] {
    static Q: std::sync::OnceLock<[u32; ELL]> = std::sync::OnceLock::new();
    *Q.get_or_init(|| { let step = 2 * N as u64; let mut qs = [0u32; ELL]; let mut p = ((1u64 << 31) / step) * step + 1; let mut k = 0;
        while k < ELL { p -= step; if is_prime(p) { qs[k] = p as u32; k += 1 } } qs })
}
impl EVec {
    /// Standard-form copy if this vector carries a lazy Montgomery factor (rk > 0), else None.
    pub fn normalized(&self) -> Option<EVec> {
        if self.rk == 0 { return None }
        let qs = moduli();
        let f: Vec<u64> = qs.iter().map(|&q| { let q = q as u128; let mut f = 1u128; for _ in 0..self.rk { f = (f << 32) % q } f as u64 }).collect(); // R^rk mod q
        let cts = self.cts.iter().map(|ct| ct.iter().map(|part| part.iter().enumerate().map(|(l, limb)| {
            let (q, fl) = (qs[l] as u64, f[l]); let sh = ((fl as u128) << 32) as u128 / q as u128; let sh = sh as u64; // Shoup
            limb.iter().map(|&z| { let z = z as u64; let r = z.wrapping_mul(fl).wrapping_sub(((z * sh) >> 32).wrapping_mul(q)); (if r >= q { r - q } else { r }) as u32 }).collect()
        }).collect()).collect()).collect();
        Some(EVec { len: self.len, cts, seeds: None, key_id: self.key_id, rk: 0 })
    }
}
/// Secret material is wiped when a context is dropped (replaced key, worker exit), not left in freed heap.
impl Drop for Ctx {
    fn drop(&mut self) {
        fn wipe<T: Copy + Default>(v: &mut [T]) { for x in v.iter_mut() { unsafe { std::ptr::write_volatile(x, T::default()) } } }
        for v in self.s.iter_mut().chain(self.s2.iter_mut()) { wipe(v) }
        for k in self.spow.iter_mut().chain(self.shared.iter_mut()) { for v in k.iter_mut() { wipe(v) } }
        for v in self.sk_coeffs.iter_mut() { wipe(v) }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}
#[no_mangle] pub unsafe extern "C" fn bgv_free_ctx(c: *mut Ctx) { if !c.is_null() { drop(Box::from_raw(c)) } }
#[no_mangle] pub unsafe extern "C" fn bgv_encrypt(c: *mut Ctx, data: *const i32, len: usize) -> *mut EVec {
    if c.is_null() { return std::ptr::null_mut() } let m: Vec<i64> = sl(data, len).iter().map(|&x| x as i64).collect(); guard(std::ptr::null_mut(), || boxed(Some((*c).encrypt(&m)))) }
#[no_mangle] pub unsafe extern "C" fn bgv_free(v: *mut EVec) { if !v.is_null() { drop(Box::from_raw(v)) } }
#[no_mangle] pub unsafe extern "C" fn bgv_len(v: *const EVec) -> usize { if v.is_null() { 0 } else { (*v).len } }
/// Heap bytes held by a ciphertext vector (for the JS GC's external-memory accounting).
#[no_mangle] pub unsafe extern "C" fn bgv_bytes(v: *const EVec) -> usize { if v.is_null() { 0 } else { (*v).cts.iter().map(|ct| ct.len() * ELL * N * 4).sum() } }
#[no_mangle] pub unsafe extern "C" fn bgv_nblocks(v: *const EVec) -> usize { if v.is_null() { 0 } else { (*v).cts.len() } }
#[no_mangle] pub unsafe extern "C" fn bgv_add(c: *const Ctx, x: *const EVec, y: *const EVec) -> *mut EVec {
    if c.is_null() || x.is_null() || y.is_null() || !same_shape(&*x, &*y) { return std::ptr::null_mut() } guard(std::ptr::null_mut(), || with_id((*x).key_id, Some((*c).add(&*x, &*y)))) }
#[no_mangle] pub unsafe extern "C" fn bgv_sum(c: *const Ctx, x: *const EVec) -> *mut EVec { if c.is_null() || x.is_null() { return std::ptr::null_mut() } guard(std::ptr::null_mut(), || with_id((*x).key_id, Some((*c).sum(&*x)))) }
#[no_mangle] pub unsafe extern "C" fn bgv_dot(c: *const Ctx, x: *const EVec, y: *const EVec) -> *mut EVec {
    if c.is_null() || x.is_null() || y.is_null() || !same_shape(&*x, &*y) { return std::ptr::null_mut() }
    if (*x).cts.iter().chain(&(*y).cts).any(|ct| ct.len() != 2) { return std::ptr::null_mut() } // fused kernel is degree-1 x degree-1 only
    guard(std::ptr::null_mut(), || with_id((*x).key_id, Some((*c).dot(&*x, &*y)))) }
#[no_mangle] pub unsafe extern "C" fn bgv_mul(c: *const Ctx, x: *const EVec, y: *const EVec) -> *mut EVec {
    if c.is_null() || x.is_null() || y.is_null() || !same_shape(&*x, &*y) { return std::ptr::null_mut() } guard(std::ptr::null_mut(), || with_id((*x).key_id, (*c).mul(&*x, &*y))) }
#[no_mangle] pub unsafe extern "C" fn bgv_mul_plain(c: *const Ctx, x: *const EVec, p: *const i32, len: usize) -> *mut EVec {
    if c.is_null() || x.is_null() { return std::ptr::null_mut() } let p: Vec<i64> = sl(p, len).iter().map(|&v| v as i64).collect(); guard(std::ptr::null_mut(), || with_id((*x).key_id, Some((*c).mul_plain(&*x, &p)))) }
#[no_mangle] pub unsafe extern "C" fn bgv_add_plain(c: *const Ctx, x: *const EVec, p: *const i32, len: usize) -> *mut EVec {
    if c.is_null() || x.is_null() { return std::ptr::null_mut() } let p: Vec<i64> = sl(p, len).iter().map(|&v| v as i64).collect(); guard(std::ptr::null_mut(), || with_id((*x).key_id, Some((*c).add_plain(&*x, &p)))) }
#[no_mangle] pub unsafe extern "C" fn bgv_encode_plain(c: *const Ctx, p: *const i32, len: usize) -> *mut PVec {
    if c.is_null() { return std::ptr::null_mut() } let p: Vec<i64> = sl(p, len).iter().map(|&v| v as i64).collect();
    guard(std::ptr::null_mut(), || Box::into_raw(Box::new((*c).encode_plain(&p)))) }
#[no_mangle] pub unsafe extern "C" fn bgv_free_plain(p: *mut PVec) { if !p.is_null() { drop(Box::from_raw(p)) } }
#[no_mangle] pub unsafe extern "C" fn bgv_plain_bytes(p: *const PVec) -> usize { if p.is_null() { 0 } else { (*p).blocks.len() * ELL * N * 4 } }
#[no_mangle] pub unsafe extern "C" fn bgv_mul_plain_enc(c: *const Ctx, x: *const EVec, p: *const PVec) -> *mut EVec {
    if c.is_null() || x.is_null() || p.is_null() { return std::ptr::null_mut() } guard(std::ptr::null_mut(), || with_id((*x).key_id, (*c).mul_plain_enc(&*x, &*p))) }
#[no_mangle] pub unsafe extern "C" fn bgv_add_plain_enc(c: *const Ctx, x: *const EVec, p: *const PVec) -> *mut EVec {
    if c.is_null() || x.is_null() || p.is_null() { return std::ptr::null_mut() } guard(std::ptr::null_mut(), || with_id((*x).key_id, (*c).add_plain_enc(&*x, &*p))) }
#[no_mangle] pub unsafe extern "C" fn bgv_mul_scalar(c: *const Ctx, x: *const EVec, k: i64) -> *mut EVec { if c.is_null() || x.is_null() { return std::ptr::null_mut() } guard(std::ptr::null_mut(), || with_id((*x).key_id, Some((*c).mul_scalar(&*x, k)))) }
#[no_mangle] pub unsafe extern "C" fn bgv_add_scalar(c: *const Ctx, x: *const EVec, k: i64) -> *mut EVec { if c.is_null() || x.is_null() { return std::ptr::null_mut() } guard(std::ptr::null_mut(), || with_id((*x).key_id, Some((*c).add_scalar(&*x, k)))) }
#[no_mangle] pub unsafe extern "C" fn bgv_affine_scalar(c: *const Ctx, x: *const EVec, a: i64, b: i64) -> *mut EVec { if c.is_null() || x.is_null() { return std::ptr::null_mut() } guard(std::ptr::null_mut(), || with_id((*x).key_id, Some((*c).affine_scalar(&*x, a, b)))) }
#[no_mangle] pub unsafe extern "C" fn bgv_mul_any(c: *const Ctx, x: *const EVec, y: *const EVec) -> *mut EVec {
    if c.is_null() || x.is_null() || y.is_null() || !same_shape(&*x, &*y) || parts(&*x) + parts(&*y) - 1 > Ctx::MAX_PARTS { return std::ptr::null_mut() }
    guard(std::ptr::null_mut(), || with_id((*x).key_id, Some((*c).mul_any(&*x, &*y)))) }
/// Serialize: returns a heap buffer (free with bgv_free_bytes) and writes its length.
#[no_mangle] pub unsafe extern "C" fn bgv_serialize(v: *const EVec, out_len: *mut usize) -> *mut u8 {
    if v.is_null() || out_len.is_null() { return std::ptr::null_mut() } let b = (*v).to_bytes().into_boxed_slice(); *out_len = b.len(); Box::into_raw(b) as *mut u8 }
/// Compact serialization of a fresh ciphertext (seed + c0); returns null if the vector is not fresh.
#[no_mangle] pub unsafe extern "C" fn bgv_serialize_seeded(v: *const EVec, out_len: *mut usize) -> *mut u8 {
    if v.is_null() || out_len.is_null() { return std::ptr::null_mut() }
    match (*v).to_bytes_seeded() { Some(b) => { let b = b.into_boxed_slice(); *out_len = b.len(); Box::into_raw(b) as *mut u8 } None => std::ptr::null_mut() } }
#[no_mangle] pub unsafe extern "C" fn bgv_deserialize_seeded(c: *const Ctx, p: *const u8, len: usize) -> *mut EVec {
    if c.is_null() { return std::ptr::null_mut() } let b = sl(p, len); guard(std::ptr::null_mut(), || boxed(EVec::from_bytes_seeded(b, &*c))) }
#[no_mangle] pub unsafe extern "C" fn bgv_free_bytes(p: *mut u8, len: usize) { if !p.is_null() { drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(p, len))) } }
/// Deserialize (validating); returns null on any mismatch or malformed input.
#[no_mangle] pub unsafe extern "C" fn bgv_deserialize(c: *const Ctx, p: *const u8, len: usize) -> *mut EVec {
    if c.is_null() { return std::ptr::null_mut() } let b = sl(p, len); guard(std::ptr::null_mut(), || boxed(EVec::from_bytes(b, &(*c).qs))) }
/// Decrypt into out[0..len) (values centered mod t).
#[no_mangle] pub unsafe extern "C" fn bgv_decrypt(c: *const Ctx, v: *const EVec, out: *mut i32) -> bool {
    if c.is_null() || v.is_null() || parts(&*v) > Ctx::MAX_PARTS || (*v).key_id != (*c).key_id { return false }
    let Some(d) = guard(None, || Some((*c).decrypt(&*v))) else { return false };
    if d.is_empty() { return true } if out.is_null() { return false }
    let o = std::slice::from_raw_parts_mut(out, d.len()); for (a, b) in o.iter_mut().zip(d) { *a = b as i32 } true }
#[no_mangle] pub unsafe extern "C" fn bgv_decrypt_total(c: *const Ctx, v: *const EVec, ok: *mut bool) -> i64 {
    let good = !c.is_null() && !v.is_null() && parts(&*v) <= Ctx::MAX_PARTS && (*v).key_id == (*c).key_id;
    let r = if good { guard(None, || Some((*c).decrypt_total(&*v))) } else { None };
    if !ok.is_null() { *ok = r.is_some() } r.unwrap_or(0) }

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn review_fixes() {
        let mut c = Ctx::new(); let x: Vec<i64> = vec![1, 2, 3]; let ex = c.encrypt(&x);
        // constants must not leak into padding slots
        assert_eq!(c.decrypt_total(&c.sum(&c.add_scalar(&ex, 1))), 9);
        assert_eq!(c.decrypt_total(&c.sum(&c.affine_scalar(&ex, 2, 5))), 2 * 6 + 15);
        assert_eq!(c.decrypt_total(&c.dot(&c.add_scalar(&ex, 1), &c.add_scalar(&ex, 2))), 2 * 3 + 3 * 4 + 4 * 5);
        assert_eq!(c.decrypt_total(&c.sum(&c.add_plain(&ex, &[1, 1, 1, 1, 1]))), 9);
        // scalars reduced mod T: huge scalars behave as their residue
        let big = (T as i64) * (1 << 20) + 3; assert_eq!(c.decrypt(&c.mul_scalar(&c.mul(&ex, &ex).unwrap(), big)), vec![3, 12, 27]);
        assert_eq!(c.decrypt(&c.add_scalar(&ex, big)), vec![4, 5, 6]);
        // full-block vector unaffected (fast path)
        let full: Vec<i64> = vec![1; N]; let ef = c.encrypt(&full); assert_eq!(c.decrypt_total(&c.sum(&c.add_scalar(&ef, 1))), Ctx::reduce_t(2 * N as i64));
        // C ABI rejects mismatched shapes, degree-2 dot, over-degree mul_any, oversize parts
        unsafe {
            let ey = c.encrypt(&[1, 2]); let cp = &c as *const Ctx;
            assert!(bgv_add(cp, &ex, &ey).is_null()); assert!(bgv_dot(cp, &c.mul(&ex, &ex).unwrap(), &ex).is_null());
            let mut hi = c.mul_any(&ex, &ex); for _ in 0..5 { hi = c.mul_any(&hi, &ex) } // 8 parts
            assert!(bgv_mul_any(cp, &hi, &hi).is_null());
            assert!(bgv_deserialize(cp, std::ptr::null(), 0).is_null());
            let e0 = bgv_encrypt(&mut c, std::ptr::null(), 0); assert!(!e0.is_null()); assert!(bgv_decrypt(cp, e0, std::ptr::null_mut())); bgv_free(e0);
        }
    }
    #[test] fn key_roundtrip() {
        let mut a = Ctx::new(); let x: Vec<i64> = (0..300).map(|i| i % 50 - 25).collect(); let ex = a.encrypt(&x);
        let bytes = ex.to_bytes_seeded().unwrap(); let key = a.export_key();
        let b = Ctx::import_key(&key).unwrap(); assert_eq!(b.decrypt(&EVec::from_bytes_seeded(&bytes, &b).unwrap()), x);
        assert_eq!(b.decrypt_shared(&a.encrypt_shared(&x)), x);
        let mut bad = key.clone(); bad[30] = 2; assert!(Ctx::import_key(&bad).is_none()); assert!(Ctx::import_key(&key[..100]).is_none());
        assert_ne!(Ctx::new().export_key(), key);
        // ciphertexts under another key are refused (not silently decrypted to garbage)
        unsafe { let other = Ctx::new(); let mut out = vec![0i32; 300];
            let ea = bgv_encrypt(&mut a, x.iter().map(|&v| v as i32).collect::<Vec<_>>().as_ptr(), 300);
            assert!(!bgv_decrypt(&other, ea, out.as_mut_ptr()));
            let eo = bgv_encrypt(&other as *const Ctx as *mut Ctx, out.as_ptr(), 300);
            assert!(bgv_add(&a, ea, eo).is_null());
            let s = bgv_add(&a, ea, ea); assert!(bgv_decrypt(&b, s, out.as_mut_ptr())); assert_eq!(out[5], 2 * x[5] as i32);
            bgv_free(ea); bgv_free(eo); bgv_free(s); }
    }
    #[test] fn encoded_plain() {
        let mut c = Ctx::new(); let n = N + 77; let x: Vec<i64> = (0..n as i64).map(|i| i % 300 - 150).collect(); let p: Vec<i64> = (0..n as i64).map(|i| (i * 7) % 90 - 45).collect();
        let ex = c.encrypt(&x); let pv = c.encode_plain(&p);
        let m = c.mul_plain_enc(&ex, &pv).unwrap(); assert_eq!(c.decrypt(&m), x.iter().zip(&p).map(|(a, b)| Ctx::reduce_t(a * b)).collect::<Vec<_>>());
        assert_eq!(c.decrypt(&m), c.decrypt(&c.mul_plain(&ex, &p)));
        let a = c.add_plain_enc(&ex, &pv).unwrap(); assert_eq!(c.decrypt(&a), x.iter().zip(&p).map(|(a, b)| a + b).collect::<Vec<_>>());
        assert_eq!(c.decrypt_total(&c.sum(&a)), Ctx::reduce_t(x.iter().zip(&p).map(|(a, b)| a + b).sum()));
        assert!(c.mul_plain_enc(&ex, &c.encode_plain(&p[..10])).is_none());
    }
    #[test] fn shared_mask() {
        let mut c = Ctx::new(); let n = 2 * SK * N + 123;
        let x: Vec<i64> = (0..n as i64).map(|i| (i * 7) % 100 - 50).collect(); let y: Vec<i64> = (0..n as i64).map(|i| (i * 13) % 50).collect();
        let (ex, ey) = (c.encrypt_shared(&x), c.encrypt_shared(&y));
        assert_eq!(c.decrypt_shared(&ex), x);
        let s = c.decrypt_shared(&c.add(&ex, &ey)); for i in 0..n { assert_eq!(s[i], x[i] + y[i]) }
        let mut sm = c.sum(&ex); sm.len = SK * N; let tot = c.decrypt_shared(&sm); let want: i64 = x.iter().sum(); let r = tot.iter().sum::<i64>().rem_euclid(T as i64);
        assert_eq!(r, want.rem_euclid(T as i64));
        let dot: i64 = x.iter().zip(&y).map(|(a, b)| a * b).sum(); let w = dot.rem_euclid(T as i64); let w = if w > T as i64 / 2 { w - T as i64 } else { w };
        assert_eq!(c.decrypt_total_dot_shared(&c.dot_shared(&ex, &ey)), w);
    }
    #[test] fn relin_free_depth() {
        let mut c = Ctx::new(); let n = N;
        // worst-case-ish values: uniform over all of Z_t (centered), the noise is plaintext-independent in BGV anyway
        let v: Vec<Vec<i64>> = (0..9).map(|k| (0..n as i64).map(|i| ((i * (2 * k + 3) * 2654435761) % 65537) - 32768).collect()).collect();
        let e: Vec<EVec> = v.iter().map(|x| c.encrypt(x)).collect();
        let center = |x: i128| -> i64 { let r = x.rem_euclid(T as i128) as i64; if r > T as i64 / 2 { r - T as i64 } else { r } };
        let mut acc = c.mul_any(&e[0], &e[1]); let mut want: Vec<i128> = (0..n).map(|i| v[0][i] as i128 * v[1][i] as i128).collect();
        for d in 3..=9 {
            acc = c.mul_any(&acc, &e[d - 1]); for i in 0..n { want[i] = center(want[i] * v[d - 1][i] as i128) as i128 }
            let got = c.decrypt(&acc); let bad = (0..n).filter(|&i| got[i] != center(want[i])).count();
            println!("degree {d}: {} wrong of {n}", bad);
        }
    }
    fn center(x: i64) -> i64 { let r = x.rem_euclid(T as i64); if r > T as i64 / 2 { r - T as i64 } else { r } }
    #[test] fn roundtrip_add_sum_dot() {
        let mut c = Ctx::new();
        let n = 3 * N + 17;
        let x: Vec<i64> = (0..n as i64).map(|i| (i * 7) % 100 - 50).collect();
        let y: Vec<i64> = (0..n as i64).map(|i| (i * 13) % 50).collect();
        let (ex, ey) = (c.encrypt(&x), c.encrypt(&y));
        assert_eq!(c.decrypt(&ex), x);
        let s = c.decrypt(&c.add(&ex, &ey)); for i in 0..n { assert_eq!(s[i], center(x[i] + y[i])) }
        assert_eq!(c.decrypt_total(&c.sum(&ex)), center(x.iter().sum()));
        let dot: i64 = x.iter().zip(&y).map(|(a, b)| a * b).sum();
        assert_eq!(c.decrypt_total(&c.dot(&ex, &ey)), center(dot));
        let rt = EVec::from_bytes(&ex.to_bytes(), &c.qs).unwrap(); assert_eq!(c.decrypt(&rt), x);
        let sb = ex.to_bytes_seeded().unwrap(); let nb = ex.cts.len(); assert_eq!(sb.len(), 40 + nb * (32 + ELL * N * 4)); assert_eq!(ex.to_bytes().len(), 40 + nb * (4 + 2 * ELL * N * 4));
        let rs = EVec::from_bytes_seeded(&sb, &c).unwrap(); assert_eq!(c.decrypt(&rs), x);
        let dsum = c.decrypt_total(&c.dot(&rs, &ey)); assert_eq!(dsum, center(x.iter().zip(&y).map(|(a, b)| a * b).sum()));
        assert!(c.add(&ex, &ey).to_bytes_seeded().is_none());
        let mut bad = ex.to_bytes(); let k = bad.len() - 1; bad[k] = 0xff; assert!(EVec::from_bytes(&bad, &c.qs).is_none()); // top byte 0xff => coefficient >= q
        assert!(EVec::from_bytes(&ex.to_bytes()[..100], &c.qs).is_none());
        let m = c.mul(&ex, &ey).unwrap(); let dm = c.decrypt(&m); for i in 0..n { assert_eq!(dm[i], center(x[i] * y[i])) }
        let w: Vec<i64> = (0..n as i64).map(|i| (i % 9) - 4).collect();
        let a = c.add_plain(&c.mul_plain(&ex, &w), &y); let da = c.decrypt(&a); for i in 0..n { assert_eq!(da[i], center(x[i] * w[i] + y[i])) }
        // sum of products (degree 2) plus a degree-1 term, then total
        let z = c.add(&m, &ex); let dz = c.decrypt(&z); for i in 0..n { assert_eq!(dz[i], center(x[i] * y[i] + x[i])) }
        assert_eq!(c.decrypt_total(&c.sum(&m)), center(dot));
        let af = c.add_scalar(&c.mul_scalar(&ex, 3), 7); let d = c.decrypt(&af); for i in 0..n { assert_eq!(d[i], center(3 * x[i] + 7)) }
        let d = c.decrypt(&c.affine_scalar(&ex, -9, 13)); for i in 0..n { assert_eq!(d[i], center(-9 * x[i] + 13)) }
        let af2 = c.add_scalar(&c.mul_scalar(&m, -5), 11); let d = c.decrypt(&af2); for i in 0..n { assert_eq!(d[i], center(-5 * x[i] * y[i] + 11)) }
    }
}

#[cfg(test)]
mod bench {
    use super::*;
    #[test] #[ignore] fn time_shared() {
        let mut c = Ctx::new(); let n = 1usize << std::env::var("LOGN_ELEMS").ok().and_then(|v| v.parse().ok()).unwrap_or(20); let x: Vec<i64> = (0..n as i64).map(|i| i % 100).collect();
        let (a, b) = (c.encrypt(&x), c.encrypt(&x)); let (sa, sb) = (c.encrypt_shared(&x), c.encrypt_shared(&x));
        let tm = |f: &dyn Fn() -> EVec| { let _ = f(); let t = std::time::Instant::now(); for _ in 0..5 { let _ = f(); } t.elapsed().as_secs_f64() / 5.0 * 1e9 / n as f64 };
        println!("add: ordinary {:.2} ns/elem, shared-mask {:.2}; sum: ordinary {:.2}, shared-mask {:.2}; dot: ordinary {:.2}, shared-mask {:.2}",
            tm(&|| c.add(&a, &b)), tm(&|| c.add(&sa, &sb)), tm(&|| c.sum(&a)), tm(&|| c.sum(&sa)), tm(&|| c.dot(&a, &b)), tm(&|| c.dot_shared(&sa, &sb)));
    }
    #[test] #[ignore] fn time_mul_any() {
        let mut c = Ctx::new(); let n = 1usize << 20;
        let x: Vec<i64> = (0..n as i64).map(|i| i % 100).collect();
        let (a, b, d) = (c.encrypt(&x), c.encrypt(&x), c.encrypt(&x));
        { // chain x^D for D = 2..=ELL+1 with mul_any (relin-free), timed per step
            let mut acc = c.mul_any(&a, &b); let mut tot = 0.0;
            for dd in 3..=(ELL + 1) { let t = std::time::Instant::now(); acc = c.mul_any(&acc, &d); let e = t.elapsed().as_secs_f64(); tot += e;
                println!("  ELL={ELL} chain step to degree {dd}: {:.1} ns/elem (cumulative from deg 2: {:.1})", e * 1e9 / n as f64, tot * 1e9 / n as f64); }
        }
        let _ = c.mul(&a, &b); let _ = c.mul_any(&a, &b); let t = std::time::Instant::now(); let m2 = c.mul(&a, &b).unwrap(); let t2 = t.elapsed().as_secs_f64();
        let t = std::time::Instant::now(); let _m3 = c.mul_any(&m2, &d); let t3 = t.elapsed().as_secs_f64();
        let t = std::time::Instant::now(); let _m2b = c.mul_any(&a, &b); let t2b = t.elapsed().as_secs_f64();
        println!("n=2^20: mul (deg1*deg1, fused) {:.1} ns/elem; mul_any deg1*deg1 {:.1} ns/elem; mul_any deg2*deg1 {:.1} ns/elem",
            t2 * 1e9 / n as f64, t2b * 1e9 / n as f64, t3 * 1e9 / n as f64);
    }
}
#[cfg(test)]
mod enc_profile {
    use super::*;
    #[test] #[ignore] fn enc_profile() {
        let mut c = Ctx::new(); let m: Vec<i64> = (0..N as i64).map(|i| i % 1000).collect(); let reps = 50;
        let tm = |f: &mut dyn FnMut()| { for _ in 0..3 { f() } let t = std::time::Instant::now(); for _ in 0..reps { f() } t.elapsed().as_secs_f64() / reps as f64 * 1e9 / N as f64 };
        let mut c2 = Ctx::new();
        println!("full encrypt_block {:.1} ns/slot", tm(&mut || { std::hint::black_box(c2.encrypt_block_seeded(&m)); }));
        println!("encode            {:.1}", tm(&mut || { std::hint::black_box(c.encode(&m)); }));
        let pm = c.encode(&m);
        println!("cbd errors        {:.1}", tm(&mut || { let v: Vec<i64> = (0..N).map(|i| pm[i] + T as i64 * c.rng.cbd()).collect(); std::hint::black_box(v); }));
        println!("lift_ntt (ELL NTT){:.1}", tm(&mut || { std::hint::black_box(c.lift_ntt(&pm)); }));
        let seed = [7u8; 32];
        println!("chacha mask       {:.1}", tm(&mut || { std::hint::black_box(c.expand_mask(&seed)); }));
        let mask = c.expand_mask(&seed);
        println!("a*s mulacc        {:.1}", tm(&mut || { for l in 0..ELL { let mut o = vec![0u32; N]; c.plans[l].mul_accumulate(&mut o, &mask[l], &c.s[l]); std::hint::black_box(o); } }));
    }
}
#[cfg(test)]
mod mulrow_bench {
    use super::*;
    #[test] fn packed_matches_scalar() {
        if !std::is_x86_feature_detected!("avx2") { return }
        let c = Ctx::new(); let mut rng = Rng::new();
        for l in 0..ELL { let (q, qn) = (c.qs[l], c.qinv_neg[l]);
            for &n in &[1usize, 7, 8, 9, 31, 1000, N] {
                let mut v: Vec<Vec<u32>> = (0..4).map(|_| (0..n).map(|_| rng.below(q)).collect()).collect();
                for w in v.iter_mut() { if n > 3 { w[0] = 0; w[1] = q - 1; w[2] = q - 1; } } // edges
                let z = vec![0u32; n]; let (mut s0, mut s1, mut s2, mut p0, mut p1, mut p2) = (z.clone(), z.clone(), z.clone(), z.clone(), z.clone(), z.clone());
                unsafe { mul_row_scalar(&v[0], &v[1], &v[2], &v[3], s0.as_mut_ptr(), s1.as_mut_ptr(), s2.as_mut_ptr(), q, qn) }
                unsafe { mul_row_avx2p(&v[0], &v[1], &v[2], &v[3], p0.as_mut_ptr(), p1.as_mut_ptr(), p2.as_mut_ptr(), q, qn) }
                assert_eq!((&s0, &s1, &s2), (&p0, &p1, &p2), "limb {l} n {n}");
                assert!(s0.iter().chain(&s1).chain(&s2).all(|&x| x < q));
            } }
    }
    #[test] fn affine_row_matches_reference() {
        let c = Ctx::new(); let mut rng = Rng::new();
        for l in 0..ELL { let q = c.qs[l];
            for &(a, b) in &[(0u32, 0u32), (1, 0), (q - 1, q - 1), (12345, 7), (q / 2, q / 3)] {
                let sh = (((a as u64) << 32) / q as u64) as u32;
                for &n in &[0usize, 5, 8, 13, N] {
                    let mut z: Vec<u32> = (0..n).map(|_| rng.below(q)).collect(); if n > 1 { z[0] = 0; z[1] = q - 1; }
                    let got = affine_row(&z, a, sh, b, q);
                    let want: Vec<u32> = z.iter().map(|&x| ((x as u64 * a as u64 + b as u64) % q as u64) as u32).collect();
                    assert_eq!(got, want, "a {a} b {b} n {n}");
                } } }
    }
    #[test] #[ignore] fn mulrow_bench() {
        let c = Ctx::new(); let q = c.qs[0]; let qn = c.qinv_neg[0];
        let n = N; let mut rng = Rng::new();
        let v: Vec<Vec<u32>> = (0..4).map(|_| (0..n).map(|_| rng.below(q)).collect()).collect();
        let (mut o0, mut o1, mut o2) = (vec![0u32; n], vec![0u32; n], vec![0u32; n]);
        let reps = 2000;
        for pass in 0..2 {
            let t = std::time::Instant::now();
            for _ in 0..reps { unsafe { mul_row_avx2(std::hint::black_box(&v[0]), &v[1], &v[2], &v[3], &mut o0, &mut o1, &mut o2, q, qn) } std::hint::black_box(&mut o0); std::hint::black_box(&mut o1); std::hint::black_box(&mut o2); }
            let a = t.elapsed().as_secs_f64() / (reps * n) as f64 * 1e9;
            let t = std::time::Instant::now();
            for _ in 0..reps { unsafe { mul_row_avx2p(std::hint::black_box(&v[0]), &v[1], &v[2], &v[3], o0.as_mut_ptr(), o1.as_mut_ptr(), o2.as_mut_ptr(), q, qn) } std::hint::black_box(&mut o0); std::hint::black_box(&mut o1); std::hint::black_box(&mut o2); }
            let b = t.elapsed().as_secs_f64() / (reps * n) as f64 * 1e9;
            if pass == 1 { println!("mul_row in cache: widened {a:.3} ns/coef, packed {b:.3} ns/coef, speedup {:.2}", a / b); }
        }
    }
}
#[cfg(test)]
mod mul_breakdown {
    use super::*;
    #[test] #[ignore] fn mul_breakdown() {
        let mut c = Ctx::new(); let n = 1 << 22; let m: Vec<i64> = (0..n as i64).map(|i| i % 100).collect();
        let x = c.encrypt(&m); let y = c.encrypt(&m);
        for _ in 0..4 { let t = std::time::Instant::now(); let z = c.mul(&x, &y).unwrap(); let e = t.elapsed().as_secs_f64(); std::hint::black_box(&z);
            println!("mul n=2^22 ell={ELL}: {:.2} ns/elem ({:.3} ns/coef-limb)", e / n as f64 * 1e9, e / (n * ELL) as f64 * 1e9); }
        // allocation + first touch alone
        for _ in 0..2 { let t = std::time::Instant::now(); let o: Vec<Vec<Vec<Vec<u32>>>> = (0..n / N).map(|_| (0..3).map(|_| (0..ELL).map(|_| vec![0u32; N]).collect()).collect()).collect(); std::hint::black_box(&o);
            println!("alloc+zero of the output: {:.2} ns/elem", t.elapsed().as_secs_f64() / n as f64 * 1e9); }
    }
}
#[cfg(test)]
mod lazy_factor {
    use super::*;
    fn c(x: i128) -> i64 { let t = T as i128; let r = x.rem_euclid(t); (if r > t / 2 { r - t } else { r }) as i64 }
    #[test] fn every_op_on_factored_inputs() {
        let mut k = Ctx::new(); let n = N + 300; // two blocks, partial last
        let a: Vec<i64> = (0..n as i64).map(|i| i % 13 - 6).collect(); let b: Vec<i64> = (0..n as i64).map(|i| (i * 7) % 11 - 5).collect();
        let (ea, eb) = (k.encrypt(&a), k.encrypt(&b));
        let m = k.mul(&ea, &eb).unwrap(); assert_eq!(m.rk, 1);
        let ab: Vec<i128> = (0..n).map(|i| a[i] as i128 * b[i] as i128).collect();
        let chk = |v: &EVec, f: &dyn Fn(usize) -> i128, what: &str| { let d = k.decrypt(v); for i in 0..n { assert_eq!(d[i], c(f(i)), "{what} slot {i}") } };
        chk(&m, &|i| ab[i], "mul");
        chk(&k.add(&m, &m), &|i| 2 * ab[i], "add same rk");
        let deg3 = T == 65537 && ELL >= 3; // capacity of this build
        // (degree-3 checks only where the build can decrypt degree 3; elsewhere they reuse m)
        let m2 = if deg3 { k.mul_any(&m, &ea) } else { k.mul_scalar(&m, 1) };
        let a3: Vec<i128> = (0..n).map(|i| if deg3 { ab[i] * a[i] as i128 } else { ab[i] }).collect();
        assert_eq!(m2.rk, if deg3 { 2 } else { 1 }); chk(&m2, &|i| a3[i], "mul_any");
        chk(&k.add(&m2, &m), &|i| a3[i] + ab[i], "add mixed rk");
        chk(&k.add(&ea, &m), &|i| a[i] as i128 + ab[i], "add fresh + factored");
        chk(&k.add_scalar(&m, 5), &|i| ab[i] + 5, "add_scalar");
        chk(&k.affine_scalar(&m, 3, -4), &|i| 3 * ab[i] - 4, "affine");
        chk(&k.mul_scalar(&m, -7), &|i| -7 * ab[i], "mul_scalar");
        chk(&k.add_plain(&m, &b), &|i| ab[i] + b[i] as i128, "add_plain");
        if deg3 {chk(&k.mul_plain(&m, &b), &|i| ab[i] * b[i] as i128, "mul_plain"); } // a product times a full plaintext polynomial needs the degree-3 budget
        let pb = k.encode_plain(&b);
        if deg3 {chk(&k.mul_plain_enc(&m, &pb).unwrap(), &|i| ab[i] * b[i] as i128, "mul_plain_enc"); } // a product times a full plaintext polynomial needs the degree-3 budget
        chk(&k.add_plain_enc(&m, &pb).unwrap(), &|i| ab[i] + b[i] as i128, "add_plain_enc");
        assert_eq!(k.decrypt_total(&k.sum(&m)), c(ab.iter().sum()), "sum");
        assert_eq!(k.decrypt_total(&k.sum(&m2)), c(a3.iter().sum()), "sum deg 3");
        let s = k.mul_scalar(&ea, 3); let mm = k.mul(&s, &eb).unwrap(); chk(&mm, &|i| 3 * ab[i], "mul of scaled");
        let back = EVec::from_bytes(&m2.to_bytes(), &k.qs).unwrap(); assert_eq!(back.rk, 0); chk(&back, &|i| a3[i], "serialize");
        // deep chain of products keeps factors bounded and correct (degree 4 needs ell >= 4 at t = 65537)
        if ELL >= 4 && T == 65537 { let m3 = k.mul_any(&m, &m); assert_eq!(m3.rk, 3); chk(&m3, &|i| ab[i] * ab[i], "mul_any deg 4"); }
    }
}
#[cfg(test)]
mod ntt_bench {
    use super::*;
    #[test] #[ignore] fn ntt_bench() {
        let c = Ctx::new(); let q = c.qs[0]; let mut rng = Rng::new();
        let mut v: Vec<u32> = (0..N).map(|_| rng.below(q)).collect();
        let reps = 3000;
        for _ in 0..2 { let t = std::time::Instant::now(); for _ in 0..reps { c.plans[0].fwd(std::hint::black_box(&mut v)); } println!("tfhe-ntt prime32 fwd N=2^14: {:.2} ns/coef", t.elapsed().as_secs_f64() / (reps * N) as f64 * 1e9); }
        for _ in 0..2 { let t = std::time::Instant::now(); for _ in 0..reps { c.plans[0].inv(std::hint::black_box(&mut v)); } println!("tfhe-ntt prime32 inv N=2^14: {:.2} ns/coef", t.elapsed().as_secs_f64() / (reps * N) as f64 * 1e9); }
        let mut seedst = chacha::Stream::new([7u8; 32], [0u8; 12]);
        let t = std::time::Instant::now(); let mut acc = 0u32; for _ in 0..reps * N / 16 { acc = acc.wrapping_add(seedst.below(q)); } std::hint::black_box(acc);
        { let step = 2 * N as u64; let mut p = (1431655765u64 / step) * step + 1; while !is_prime(p) { p -= step } let pl = Plan::try_new(N, p as u32).unwrap();
          let mut w: Vec<u32> = (0..N).map(|_| rng.below(p as u32)).collect();
          for _ in 0..2 { let t = std::time::Instant::now(); for _ in 0..reps { pl.fwd(std::hint::black_box(&mut w)); } println!("fwd with q = {p} (< 1431655766, fast path): {:.2} ns/coef", t.elapsed().as_secs_f64() / (reps * N) as f64 * 1e9); } }
        println!("chacha Stream::below: {:.2} ns/word", t.elapsed().as_secs_f64() / (reps * N / 16) as f64 * 1e9);
    }
}
