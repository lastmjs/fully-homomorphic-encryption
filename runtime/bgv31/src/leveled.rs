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
pub struct LCtx {
    pub qs: Vec<u32>, // q_0..q_{L-1}
    pub p: u32,       // special prime
    plans: Vec<Plan>, // L + 1 plans; the last is P's
    tplan: Plan,
    s: Vec<Vec<u32>>,   // secret in NTT form per modulus (L + 1)
    s2: Vec<Vec<u32>>,  // s^2 (decryption of 3-part ciphertexts)
    spow: Vec<Vec<Vec<u32>>>, // s^k, k = 0..=MAXP-1, per modulus (decryption of relin-free ciphertexts)
    ms: Vec<M>,         // arithmetic per modulus (L + 1)
    rng: Rng,
}
/// Key-switching key for s^2: per digit i, (b_i, a_i) over the L + 1 moduli, stored times R (Montgomery).
pub struct Evk { b: Vec<Vec<Vec<u32>>>, a: Vec<Vec<Vec<u32>>> }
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
    /// x mod q for x < q * 2^32 (lazy accumulators)
    #[inline(always)] fn reduce(&self, x: u64) -> u32 { self.red(self.mont(self.red(self.mont(x)) * self.r2)) as u32 }
    /// v mod q for a signed value |v| < q * 2^31
    #[inline(always)] fn from_i64(&self, v: i64) -> u32 { let q = self.q as i64; if v >= 0 && v < q { v as u32 } else if v < 0 && v > -q { (v + q) as u32 } else { v.rem_euclid(q) as u32 } }
}
#[inline(always)] fn ad(a: u32, b: u32, q: u32) -> u32 { let s = a + b; if s >= q { s - q } else { s } }
#[inline(always)] fn sb(a: u32, b: u32, q: u32) -> u32 { if a >= b { a - b } else { a + q - b } }
fn inv(a: u64, m: u64) -> u64 { powmod(a % m, m - 2, m) }
fn tinv(a: u64) -> u32 { powmod(a % T as u64, T as u64 - 2, T as u64) as u32 }

impl LCtx {
    /// L ciphertext limbs (31-bit primes) plus one special prime.
    pub fn new(levels: usize) -> LCtx {
        let step = 2 * N as u64; let mut ps = vec![]; let mut p = ((1u64 << 31) / step) * step + 1;
        while ps.len() < levels + 1 { p -= step; if is_prime(p) { ps.push(p as u32) } }
        let plans: Vec<Plan> = ps.iter().map(|&q| Plan::try_new(N, q).unwrap()).collect();
        let mut rng = Rng::new();
        let sc: Vec<i64> = (0..N).map(|_| rng.ternary()).collect();
        let mut c = LCtx { qs: ps[..levels].to_vec(), p: ps[levels], plans, tplan: Plan::try_new(N, T).unwrap(), s: vec![], s2: vec![], spow: vec![], ms: ps.iter().map(|&q| M::new(q)).collect(), rng };
        c.s = (0..=levels).map(|j| c.ntt_of(&sc, j)).collect();
        c.s2 = (0..=levels).map(|j| { let q = c.modulus(j); c.s[j].iter().map(|&x| mm(x, x, q)).collect() }).collect();
        let mut spow = vec![(0..=levels).map(|_| vec![1u32; N]).collect::<Vec<Vec<u32>>>()];
        for k in 1..MAXP { let prev = &spow[k - 1]; let nx = (0..=levels).map(|j| { let q = c.modulus(j); (0..N).map(|i| mm(prev[j][i], c.s[j][i], q)).collect() }).collect(); spow.push(nx); }
        c.spow = spow;
        c
    }
    pub fn levels(&self) -> usize { self.qs.len() }
    fn modulus(&self, j: usize) -> u32 { if j < self.qs.len() { self.qs[j] } else { self.p } }
    /// NTT of an integer polynomial reduced mod modulus j (j = L is P).
    fn ntt_of(&self, v: &[i64], j: usize) -> Vec<u32> { let q = self.modulus(j) as i64; let mut p: Vec<u32> = v.iter().map(|&x| x.rem_euclid(q) as u32).collect(); self.plans[j].fwd(&mut p); p }
    fn intt(&self, v: &[u32], j: usize) -> Vec<u32> { let mut p = v.to_vec(); self.plans[j].inv(&mut p); self.plans[j].normalize(&mut p); p }
    fn encode(&self, m: &[i64]) -> Vec<i64> {
        let mut p: Vec<u32> = (0..N).map(|i| if i < m.len() { m[i].rem_euclid(T as i64) as u32 } else { 0 }).collect();
        self.tplan.inv(&mut p); self.tplan.normalize(&mut p);
        p.into_iter().map(|x| if x > T / 2 { x as i64 - T as i64 } else { x as i64 }).collect()
    }
    /// Fresh encryption at the top level: c1 = a, c0 = -a s + t e + m.
    pub fn encrypt(&mut self, m: &[i64]) -> LCt {
        let pm = self.encode(m); let te: Vec<i64> = (0..N).map(|i| pm[i] + T as i64 * self.rng.cbd()).collect();
        let l = self.levels(); let (mut c0, mut c1) = (vec![], vec![]);
        for j in 0..l { let q = self.qs[j]; let a: Vec<u32> = (0..N).map(|_| self.rng.below(q)).collect(); let e = self.ntt_of(&te, j);
            c0.push((0..N).map(|i| sb(e[i], mm(a[i], self.s[j][i], q), q)).collect()); c1.push(a); }
        LCt { parts: vec![c0, c1], fac: 1 }
    }
    /// Key-switching key for s^2 -> s (generated by the key holder, sent to the server).
    pub fn evk(&mut self) -> Evk {
        let l = self.levels(); let (mut bs, mut as_) = (vec![], vec![]);
        for i in 0..l {
            let e: Vec<i64> = (0..N).map(|_| T as i64 * self.rng.cbd()).collect();
            let (mut b, mut a) = (vec![], vec![]);
            for j in 0..=l { let q = self.modulus(j); let aj: Vec<u32> = (0..N).map(|_| self.rng.below(q)).collect(); let ej = self.ntt_of(&e, j);
                let pm = (self.p as u64 % q as u64) as u32;
                let r = ((1u64 << 32) % q as u64) as u32; // store b, a times R so relin needs one Montgomery step
                b.push((0..N).map(|k| { let mut v = sb(ej[k], mm(aj[k], self.s[j][k], q), q); if j == i { v = ad(v, mm(pm, self.s2[j][k], q), q) } mm(v, r, q) }).collect());
                a.push(aj.iter().map(|&v| mm(v, r, q)).collect()); }
            bs.push(b); as_.push(a);
        }
        Evk { b: bs, a: as_ }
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
        let q: Vec<u64> = qs.iter().map(|&x| x as u64).collect(); let t = T as u64;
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
        let finv = tinv(c.fac as u64) as u64;
        p.into_iter().map(|x| { let x = (x as u64 * finv % t) as i64; if x > T as i64 / 2 { x - T as i64 } else { x } }).collect()
    }

    // ---------------- server side (no secret) ----------------
    pub fn add(&self, x: &LCt, y: &LCt) -> LCt {
        assert!(x.level() == y.level() && x.fac == y.fac, "operands must be at the same level and factor");
        let n = x.parts.len().max(y.parts.len());
        let parts = (0..n).map(|p| (0..x.level()).map(|j| { let q = self.qs[j];
            match (x.parts.get(p), y.parts.get(p)) { (Some(a), Some(b)) => (0..N).map(|i| ad(a[j][i], b[j][i], q)).collect(), (Some(a), None) => a[j].clone(), (None, Some(b)) => b[j].clone(), _ => unreachable!() } }).collect()).collect();
        LCt { parts, fac: x.fac }
    }
    /// Tensor product of two 2-part ciphertexts -> 3 parts (relinearize next).
    pub fn mul_raw(&self, x: &LCt, y: &LCt) -> LCt {
        assert!(x.level() == y.level() && x.parts.len() == 2 && y.parts.len() == 2);
        let mut parts = vec![vec![], vec![], vec![]];
        for j in 0..x.level() { let (m, q) = (self.ms[j], self.qs[j]); let (a0, a1, b0, b1) = (&x.parts[0][j], &x.parts[1][j], &y.parts[0][j], &y.parts[1][j]);
            parts[0].push((0..N).map(|i| m.mul(a0[i], b0[i])).collect());
            parts[1].push((0..N).map(|i| m.reduce(a0[i] as u64 * b1[i] as u64 + a1[i] as u64 * b0[i] as u64)).collect()); // < 2 q^2 < q 2^32
            parts[2].push((0..N).map(|i| m.mul(a1[i], b1[i])).collect()); let _ = q; }
        LCt { parts, fac: mm(x.fac, y.fac, T) }
    }
    /// delta = t * [t^-1 x]_d (centered), for x in [0, d) coefficients: delta = x mod d, delta = 0 mod t.
    /// Returns r with delta = t * r, |r| <= d / 2.
    fn delta(&self, x: &[u32], dj: usize) -> Vec<i64> {
        let (md, d) = (self.ms[dj], self.modulus(dj)); let ti = inv(T as u64, d as u64) as u32;
        x.iter().map(|&v| { let mut r = md.mul(v, ti) as i64; if r > d as i64 / 2 { r -= d as i64 } r }).collect()
    }
    /// (acc - delta) / d per limb j < l, where acc has limbs 0..l plus the divisor's limb at index `dj`.
    fn div_round(&self, acc: &[Vec<u32>], l: usize, dj: usize) -> Vec<Vec<u32>> {
        let d = self.modulus(dj); let r = self.delta(&self.intt(&acc[dj], dj), dj);
        (0..l).map(|j| { let (m, q) = (self.ms[j], self.qs[j]); let tq = T % q; let dinv = inv(d as u64, q as u64) as u32;
            let mut dl: Vec<u32> = r.iter().map(|&v| m.mul(m.from_i64(v), tq)).collect(); self.plans[j].fwd(&mut dl); // delta = t r mod q
            (0..N).map(|i| m.mul(sb(acc[j][i], dl[i], q), dinv)).collect() }).collect()
    }
    /// Relinearize a 3-part ciphertext: c2 s^2 -> (c0', c1') via the evk (hybrid key switching through P).
    pub fn relin(&self, x: &LCt, k: &Evk) -> LCt {
        assert!(x.parts.len() == 3); let l = x.level(); let pj = self.levels(); // P's index
        let idx: Vec<usize> = (0..l).chain(std::iter::once(pj)).collect(); // moduli in use: q_0..q_{l-1}, P
        let mut acc0: Vec<Vec<u64>> = idx.iter().map(|_| vec![0u64; N]).collect(); let mut acc1 = acc0.clone(); // sums of < 2q terms
        for i in 0..l {
            let d = self.intt(&x.parts[2][i], i); // digit i: [c2]_{q_i} as coefficients in [0, q_i)
            for (slot, &j) in idx.iter().enumerate() {
                let q = self.modulus(j);
                let m = self.ms[j];
                let dn: Vec<u32> = if j == i { x.parts[2][i].clone() } else { let mut v: Vec<u32> = d.iter().map(|&z| if z >= q { z - q } else { z }).collect(); self.plans[j].fwd(&mut v); v }; // z < 2^31 < 2q
                let (b, a, o0, o1) = (&k.b[i][j], &k.a[i][j], &mut acc0[slot], &mut acc1[slot]);
                for t in 0..N { o0[t] += m.mont(dn[t] as u64 * b[t] as u64); o1[t] += m.mont(dn[t] as u64 * a[t] as u64); }
            }
        }
        // acc has limbs [q_0..q_{l-1}, P]; div_round expects the divisor's limb at its modulus index
        let full = |acc: Vec<Vec<u64>>| -> Vec<Vec<u32>> { let mut v = vec![vec![]; pj + 1]; for (slot, &j) in idx.iter().enumerate() { let m = self.ms[j]; v[j] = acc[slot].iter().map(|&z| m.reduce(z)).collect() } v };
        let (o0, o1) = (self.div_round(&full(acc0), l, pj), self.div_round(&full(acc1), l, pj));
        let parts = vec![(0..l).map(|j| { let q = self.qs[j]; (0..N).map(|i| ad(x.parts[0][j][i], o0[j][i], q)).collect() }).collect(),
                         (0..l).map(|j| { let q = self.qs[j]; (0..N).map(|i| ad(x.parts[1][j][i], o1[j][i], q)).collect() }).collect()];
        LCt { parts, fac: x.fac }
    }
    /// Drop the last limb (divide by q_{l-1} with the BGV correction). Message factor *= q^-1 mod t.
    pub fn mod_switch(&self, x: &LCt) -> LCt {
        let l = x.level(); assert!(l >= 2); let qk = self.qs[l - 1];
        let parts = x.parts.iter().map(|p| self.div_round(p, l - 1, l - 1)).collect();
        LCt { parts, fac: mm(x.fac, tinv(qk as u64), T) }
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
        LCt { parts, fac: mm(x.fac, y.fac, T) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn c(x: i128) -> i64 { let t = T as i128; let r = x.rem_euclid(t); (if r > t / 2 { r - t } else { r }) as i64 }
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
            // relin-free alternative: x^8 by 3 squarings with mod switches vs with relinearization
            if levels >= 4 { let t0 = std::time::Instant::now(); let x2 = k.mod_switch(&k.mul_any(&x, &x)); let x4 = k.mod_switch(&k.mul_any(&x2, &x2)); let x8 = k.mod_switch(&k.mul_any(&x4, &x4)); std::hint::black_box(&x8); let a = t0.elapsed().as_secs_f64();
              let t0 = std::time::Instant::now(); let y2 = k.mod_switch(&k.mul(&x, &x, &ev)); let y4 = k.mod_switch(&k.mul(&y2, &y2, &ev)); let y8 = k.mod_switch(&k.mul(&y4, &y4, &ev)); std::hint::black_box(&y8); let b = t0.elapsed().as_secs_f64();
              println!("      x^8 from L={levels}: relin-free + mod switch {:.0} ns/slot, relin + mod switch {:.0} ns/slot", ns(a), ns(b)); }
        }
    }
}
