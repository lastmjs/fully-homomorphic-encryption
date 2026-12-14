//! Secret-key RNS-BGV, N = 2^14, t = 65537, three 31-bit primes (logQ ≈ 93; 128-bit security needs
//! logQ ≤ 438 at N = 2^14 for ternary secrets, so this is far inside the bound).
//! Ciphertexts are stored in NTT form per limb. Plaintext slots: m ∈ Z_t^N via an NTT mod t.
//! Decryption: m = [c0 + c1 s (+ c2 s^2)]_Q mod t (centered).
use tfhe_ntt::prime32::Plan;

pub const LOGN: usize = 14;
pub const N: usize = 1 << LOGN;
pub const T: u32 = 65537;
pub const ELL: usize = 3;

fn is_prime(n: u64) -> bool { if n < 2 { return false } let mut d = 2; while d * d <= n { if n % d == 0 { return false } d += 1 } true }
fn powmod(mut a: u64, mut e: u64, m: u64) -> u64 { let mut r = 1u64; a %= m; while e > 0 { if e & 1 == 1 { r = r * a % m } a = a * a % m; e >>= 1 } r }

/// Buffered OS randomness (getrandom = the kernel CSPRNG).
struct Rng { buf: Vec<u8>, pos: usize }
impl Rng {
    fn new() -> Self { Rng { buf: vec![0u8; 1 << 16], pos: 1 << 16 } }
    fn u32(&mut self) -> u32 {
        if self.pos + 4 > self.buf.len() { getrandom::getrandom(&mut self.buf).expect("OS randomness"); self.pos = 0; }
        let v = u32::from_le_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap()); self.pos += 4; v
    }
    /// Uniform in [0, q) by rejection.
    fn below(&mut self, q: u32) -> u32 { let lim = u32::MAX - u32::MAX % q; loop { let x = self.u32(); if x < lim { return x % q } } }
    /// Centered binomial, eta = 21 (variance 10.5, sigma ≈ 3.24), the usual RLWE error width.
    fn cbd(&mut self) -> i64 { let a = self.u32() & 0x1f_ffff; let b = self.u32() & 0x1f_ffff; a.count_ones() as i64 - b.count_ones() as i64 }
    fn ternary(&mut self) -> i64 { loop { let x = self.u32() & 3; if x < 3 { return x as i64 - 1 } } }
}

pub struct Ctx {
    pub qs: [u32; ELL],
    plans: Vec<Plan>,
    tplan: Plan,
    qinv_neg: [u32; ELL],   // -q^{-1} mod 2^32 (Montgomery)
    r_mod: [u64; ELL],      // 2^32 mod q
    s: Vec<Vec<u32>>,       // secret key, NTT form per limb
    s2: Vec<Vec<u32>>,      // s^2, NTT form per limb
    rng: Rng,
}

/// An encrypted vector: `cts[k][part][limb][coeff]`, degree 1 (2 parts) or 2 (3 parts).
pub struct EVec { pub len: usize, pub cts: Vec<Vec<Vec<Vec<u32>>>> }

impl Ctx {
    pub fn new() -> Ctx {
        let step = 2 * N as u64; let mut qs = [0u32; ELL]; let mut p = ((1u64 << 31) / step) * step + 1; let mut k = 0;
        while k < ELL { p -= step; if is_prime(p) { qs[k] = p as u32; k += 1 } }
        let plans: Vec<Plan> = qs.iter().map(|&q| Plan::try_new(N, q).unwrap()).collect();
        let tplan = Plan::try_new(N, T).unwrap();
        let mut qinv_neg = [0u32; ELL]; let mut r_mod = [0u64; ELL];
        for i in 0..ELL { let q = qs[i]; let mut x: u32 = 1; for _ in 0..5 { x = x.wrapping_mul(2u32.wrapping_sub(q.wrapping_mul(x))) } qinv_neg[i] = x.wrapping_neg(); r_mod[i] = (1u64 << 32) % q as u64; }
        let mut rng = Rng::new();
        let sc: Vec<i64> = (0..N).map(|_| rng.ternary()).collect();
        let mut c = Ctx { qs, plans, tplan, qinv_neg, r_mod, s: vec![], s2: vec![], rng };
        c.s = c.lift_ntt(&sc);
        c.s2 = (0..ELL).map(|l| { let mut o = vec![0u32; N]; c.plans[l].mul_accumulate(&mut o, &c.s[l], &c.s[l]); o }).collect();
        c
    }
    /// Small signed coefficients -> NTT form in every limb.
    fn lift_ntt(&self, v: &[i64]) -> Vec<Vec<u32>> {
        (0..ELL).map(|l| { let q = self.qs[l] as i64; let mut p: Vec<u32> = v.iter().map(|&x| x.rem_euclid(q) as u32).collect(); self.plans[l].fwd(&mut p); p }).collect()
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
    fn encrypt_block(&mut self, m: &[i64]) -> Vec<Vec<Vec<u32>>> {
        let pm = self.encode(m);
        let te: Vec<i64> = (0..N).map(|i| pm[i] + T as i64 * self.rng.cbd()).collect();
        let te = self.lift_ntt(&te);
        let mut c0 = vec![]; let mut c1 = vec![];
        for l in 0..ELL {
            let q = self.qs[l];
            let a: Vec<u32> = (0..N).map(|_| self.rng.below(q)).collect();
            let mut as_ = vec![0u32; N]; self.plans[l].mul_accumulate(&mut as_, &a, &self.s[l]);
            c0.push((0..N).map(|i| { let v = te[l][i] as u64 + q as u64 - as_[i] as u64; (v % q as u64) as u32 }).collect());
            c1.push(a);
        }
        vec![c0, c1]
    }
    pub fn encrypt(&mut self, m: &[i64]) -> EVec {
        let cts = m.chunks(N).map(|c| self.encrypt_block(c)).collect::<Vec<_>>();
        EVec { len: m.len(), cts: if cts.is_empty() { vec![self.encrypt_block(&[])] } else { cts } }
    }
    /// Decrypt one ciphertext to slot values.
    fn decrypt_block(&self, ct: &Vec<Vec<Vec<u32>>>) -> Vec<i64> {
        // per limb: v = c0 + c1 s (+ c2 s^2) in NTT form, then coefficients.
        let mut limbs: Vec<Vec<u32>> = vec![];
        for l in 0..ELL {
            let q = self.qs[l]; let mut v = ct[0][l].clone();
            self.plans[l].mul_accumulate(&mut v, &ct[1][l], &self.s[l]);
            if ct.len() == 3 { self.plans[l].mul_accumulate(&mut v, &ct[2][l], &self.s2[l]); }
            for x in v.iter_mut() { *x %= q; }
            self.plans[l].inv(&mut v); self.plans[l].normalize(&mut v); limbs.push(v);
        }
        // CRT to Z_Q (Q < 2^93), center, reduce mod t.
        let q: Vec<u128> = self.qs.iter().map(|&x| x as u128).collect();
        let big_q: u128 = q.iter().product();
        let coef: Vec<u128> = (0..ELL).map(|i| { let qi_hat = big_q / q[i]; let inv = powmod((qi_hat % q[i]) as u64, q[i] as u64 - 2, q[i] as u64) as u128; qi_hat * inv % big_q }).collect();
        let mulmod = |a: u128, b: u128| -> u128 { // a, b < Q < 2^93: split b to avoid overflow
            let (mut r, mut a, mut b) = (0u128, a % big_q, b); while b > 0 { if b & 1 == 1 { r = (r + a) % big_q } a = (a << 1) % big_q; b >>= 1 } r };
        let coeffs: Vec<u32> = (0..N).map(|j| {
            let mut x: u128 = 0; for i in 0..ELL { x = (x + mulmod(limbs[i][j] as u128, coef[i])) % big_q }
            let centered: i128 = if x > big_q / 2 { x as i128 - big_q as i128 } else { x as i128 };
            centered.rem_euclid(T as i128) as u32
        }).collect();
        self.decode(&coeffs)
    }
    pub fn decrypt(&self, v: &EVec) -> Vec<i64> {
        let mut out = Vec::with_capacity(v.len);
        for ct in &v.cts { let d = self.decrypt_block(ct); for x in d { if out.len() < v.len { out.push(x) } } }
        out
    }
    /// Decrypt and sum all slots (client-side slot-sum for `sum`/`dot` results), centered mod t.
    pub fn decrypt_total(&self, v: &EVec) -> i64 {
        let mut s: i64 = 0; for ct in &v.cts { for x in self.decrypt_block(ct) { s += x } }
        let r = s.rem_euclid(T as i64); if r > T as i64 / 2 { r - T as i64 } else { r }
    }

    // ---------------- server-side operations (no key) ----------------
    pub fn add(&self, x: &EVec, y: &EVec) -> EVec {
        let cts = x.cts.iter().zip(&y.cts).map(|(a, b)| (0..2).map(|p| (0..ELL).map(|l| { let q = self.qs[l];
            a[p][l].iter().zip(&b[p][l]).map(|(&u, &v)| { let s = u + v; if s >= q { s - q } else { s } }).collect() }).collect()).collect()).collect();
        EVec { len: x.len, cts }
    }
    /// Sum of all elements, as one ciphertext whose *slots* sum to the answer (client finishes with decrypt_total).
    pub fn sum(&self, x: &EVec) -> EVec {
        let mut acc: Vec<Vec<Vec<u64>>> = (0..2).map(|_| (0..ELL).map(|_| vec![0u64; N]).collect()).collect();
        for ct in &x.cts { for p in 0..2 { for l in 0..ELL { let (o, s) = (&mut acc[p][l], &ct[p][l]); for i in 0..N { o[i] += s[i] as u64 } } } }
        let ct = acc.into_iter().map(|part| part.into_iter().enumerate().map(|(l, v)| { let q = self.qs[l] as u64; v.into_iter().map(|z| (z % q) as u32).collect() }).collect()).collect();
        EVec { len: N, cts: vec![ct] }
    }
    /// <x, y>: fused Karatsuba tensor, Montgomery products, lazy u64 accumulators. Returns one degree-2
    /// ciphertext whose slots sum to the dot product (no relinearization; client decrypts with s^2).
    pub fn dot(&self, x: &EVec, y: &EVec) -> EVec {
        #[inline(always)] fn mont(x: u64, q: u32, qn: u32) -> u64 { let m = (x as u32).wrapping_mul(qn); (x + m as u64 * q as u64) >> 32 }
        let mut f: Vec<Vec<Vec<u64>>> = (0..3).map(|_| (0..ELL).map(|_| vec![0u64; N]).collect()).collect();
        for (a, b) in x.cts.iter().zip(&y.cts) {
            for l in 0..ELL {
                let (q, qn) = (self.qs[l], self.qinv_neg[l]); let qq = q as u64;
                let (a0, a1, b0, b1) = (&a[0][l][..], &a[1][l][..], &b[0][l][..], &b[1][l][..]);
                let (lo, rest) = f.split_at_mut(1); let (mid, hi) = rest.split_at_mut(1);
                let (o0, o1, o2) = (&mut lo[0][l][..], &mut mid[0][l][..], &mut hi[0][l][..]);
                for i in 0..N {
                    let (x0, x1, y0, y1) = (a0[i] as u64, a1[i] as u64, b0[i] as u64, b1[i] as u64);
                    let (sx, sy) = (x0 + x1, y0 + y1); let sx = if sx >= qq { sx - qq } else { sx }; let sy = if sy >= qq { sy - qq } else { sy };
                    o0[i] += mont(x0 * y0, q, qn); o2[i] += mont(x1 * y1, q, qn); o1[i] += mont(sx * sy, q, qn);
                }
            }
        }
        // Finish: reduce, Karatsuba middle term, remove Montgomery factor (multiply by R = 2^32 mod q).
        let mut out: Vec<Vec<Vec<u32>>> = (0..3).map(|_| vec![]).collect();
        for l in 0..ELL {
            let qq = self.qs[l] as u64; let r = self.r_mod[l];
            let v0: Vec<u64> = f[0][l].iter().map(|z| z % qq).collect(); let v2: Vec<u64> = f[2][l].iter().map(|z| z % qq).collect();
            let v1: Vec<u64> = f[1][l].iter().zip(&v0).zip(&v2).map(|((z, a), b)| (z % qq + 2 * qq - a - b) % qq).collect();
            for (k, v) in [v0, v1, v2].into_iter().enumerate() { out[k].push(v.into_iter().map(|z| (z * r % qq) as u32).collect()); }
        }
        EVec { len: N, cts: vec![out] }
    }
}

// ---------------- C ABI ----------------
#[no_mangle] pub extern "C" fn bgv_new() -> *mut Ctx { Box::into_raw(Box::new(Ctx::new())) }
#[no_mangle] pub unsafe extern "C" fn bgv_free_ctx(c: *mut Ctx) { if !c.is_null() { drop(Box::from_raw(c)) } }
#[no_mangle] pub unsafe extern "C" fn bgv_encrypt(c: *mut Ctx, data: *const i32, len: usize) -> *mut EVec {
    let m: Vec<i64> = std::slice::from_raw_parts(data, len).iter().map(|&x| x as i64).collect();
    Box::into_raw(Box::new((*c).encrypt(&m)))
}
#[no_mangle] pub unsafe extern "C" fn bgv_free(v: *mut EVec) { if !v.is_null() { drop(Box::from_raw(v)) } }
#[no_mangle] pub unsafe extern "C" fn bgv_len(v: *const EVec) -> usize { (*v).len }
#[no_mangle] pub unsafe extern "C" fn bgv_nblocks(v: *const EVec) -> usize { (*v).cts.len() }
#[no_mangle] pub unsafe extern "C" fn bgv_add(c: *const Ctx, x: *const EVec, y: *const EVec) -> *mut EVec {
    if (*x).cts.len() != (*y).cts.len() { return std::ptr::null_mut() } Box::into_raw(Box::new((*c).add(&*x, &*y))) }
#[no_mangle] pub unsafe extern "C" fn bgv_sum(c: *const Ctx, x: *const EVec) -> *mut EVec { Box::into_raw(Box::new((*c).sum(&*x))) }
#[no_mangle] pub unsafe extern "C" fn bgv_dot(c: *const Ctx, x: *const EVec, y: *const EVec) -> *mut EVec {
    if (*x).cts.len() != (*y).cts.len() { return std::ptr::null_mut() } Box::into_raw(Box::new((*c).dot(&*x, &*y))) }
/// Decrypt into out[0..len) (values centered mod t).
#[no_mangle] pub unsafe extern "C" fn bgv_decrypt(c: *const Ctx, v: *const EVec, out: *mut i32) {
    let d = (*c).decrypt(&*v); let o = std::slice::from_raw_parts_mut(out, d.len()); for (a, b) in o.iter_mut().zip(d) { *a = b as i32 } }
#[no_mangle] pub unsafe extern "C" fn bgv_decrypt_total(c: *const Ctx, v: *const EVec) -> i64 { (*c).decrypt_total(&*v) }

#[cfg(test)]
mod tests {
    use super::*;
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
    }
}
