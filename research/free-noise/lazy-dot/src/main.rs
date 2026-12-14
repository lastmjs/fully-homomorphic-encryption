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
    // Karatsuba variant: acc0 += a0 b0, acc2 += a1 b1, accK += (a0+a1)(b0+b1); acc1 = accK - acc0 - acc2 at the end.
    // (i) sums computed on the fly; (ii) sums precomputed and stored with each ciphertext (1.5x storage).
    let addq = |x: &[u32], y: &[u32], q: u32, o: &mut [u32]| { for ((o, &u), &v) in o.iter_mut().zip(x).zip(y) { let s = u + v; *o = if s >= q { s - q } else { s }; } };
    let mut kacc: Vec<Vec<Vec<u32>>> = (0..3).map(|_| (0..ell).map(|_| vec![0u32; n]).collect()).collect();
    let (mut sa, mut sb) = (vec![0u32; n], vec![0u32; n]);
    let mut kara = || { for c in 0..cts { let (a, b) = (&xa[c], &yb[c]); for l in 0..ell { let pl = &plans[l]; let q = ps[l];
        pl.mul_accumulate(&mut kacc[0][l], &a[0][l], &b[0][l]); pl.mul_accumulate(&mut kacc[2][l], &a[1][l], &b[1][l]);
        addq(&a[0][l], &a[1][l], q, &mut sa); addq(&b[0][l], &b[1][l], q, &mut sb); pl.mul_accumulate(&mut kacc[1][l], &sa, &sb); } } };
    kara(); let t = Instant::now(); for _ in 0..reps { kara() } let dk = t.elapsed().as_secs_f64() / reps as f64;
    let xs: Vec<Vec<Vec<u32>>> = xa.iter().map(|a| (0..ell).map(|l| { let mut o = vec![0u32; n]; addq(&a[0][l], &a[1][l], ps[l], &mut o); o }).collect()).collect();
    let ys: Vec<Vec<Vec<u32>>> = yb.iter().map(|a| (0..ell).map(|l| { let mut o = vec![0u32; n]; addq(&a[0][l], &a[1][l], ps[l], &mut o); o }).collect()).collect();
    let mut kara2 = || { for c in 0..cts { let (a, b) = (&xa[c], &yb[c]); for l in 0..ell { let pl = &plans[l];
        pl.mul_accumulate(&mut kacc[0][l], &a[0][l], &b[0][l]); pl.mul_accumulate(&mut kacc[2][l], &a[1][l], &b[1][l]);
        pl.mul_accumulate(&mut kacc[1][l], &xs[c][l], &ys[c][l]); } } };
    kara2(); let t = Instant::now(); for _ in 0..reps { kara2() } let dk2 = t.elapsed().as_secs_f64() / reps as f64;
    println!("karatsuba on-the-fly: {:.2} ns/elem; karatsuba precomputed sums: {:.2} ns/elem (schoolbook {:.2})", dk * 1e9 / elems as f64, dk2 * 1e9 / elems as f64, dt * 1e9 / elems as f64);
    // Fused Karatsuba kernel: one pass per coefficient, Montgomery products (result < 2q, scaled by R^-1),
    // accumulated lazily in u64 (no per-step reduction; reduce once at the end). Same R^-1 on all terms.
    let qinv: Vec<u32> = ps.iter().map(|&q| { let mut x: u32 = 1; for _ in 0..5 { x = x.wrapping_mul(2u32.wrapping_sub(q.wrapping_mul(x))); } x.wrapping_neg() }).collect();
    let mut f0: Vec<Vec<u64>> = (0..ell).map(|_| vec![0u64; n]).collect(); let mut f1 = f0.clone(); let mut f2 = f0.clone();
    #[inline(always)] fn mont(x: u64, q: u32, qn: u32) -> u64 { let m = (x as u32).wrapping_mul(qn); (x + m as u64 * q as u64) >> 32 }
    let mut fused = || { for c in 0..cts { let (a, b) = (&xa[c], &yb[c]); for l in 0..ell { let (q, qn) = (ps[l], qinv[l]);
        let (a0, a1, b0, b1) = (&a[0][l][..], &a[1][l][..], &b[0][l][..], &b[1][l][..]);
        let (o0, o1, o2) = (&mut f0[l][..], &mut f1[l][..], &mut f2[l][..]);
        for i in 0..n {
            let (x0, x1, y0, y1) = (a0[i] as u64, a1[i] as u64, b0[i] as u64, b1[i] as u64);
            let (sx, sy) = (x0 + x1, y0 + y1); let qq = q as u64; let sx = if sx >= qq { sx - qq } else { sx }; let sy = if sy >= qq { sy - qq } else { sy };
            o0[i] += mont(x0 * y0, q, qn); o2[i] += mont(x1 * y1, q, qn); o1[i] += mont(sx * sy, q, qn);
        } } } };
    fused(); let t = Instant::now(); for _ in 0..reps { fused() } let df = t.elapsed().as_secs_f64() / reps as f64;
    println!("fused karatsuba montgomery lazy-u64: {:.2} ns/elem ({:.1} cycles)", df * 1e9 / elems as f64, df * 3e9 / elems as f64);
    // Exactness check of one pass vs tfhe-ntt reference: fused (times R) must equal schoolbook per limb.
    {
        let mut r: Vec<Vec<Vec<u32>>> = (0..3).map(|_| (0..ell).map(|_| vec![0u32; n]).collect()).collect();
        let mut g: Vec<Vec<Vec<u64>>> = (0..3).map(|_| (0..ell).map(|_| vec![0u64; n]).collect()).collect();
        for c in 0..cts { let (a, b) = (&xa[c], &yb[c]); for l in 0..ell { let pl = &plans[l]; let (q, qn) = (ps[l], qinv[l]); let qq = q as u64;
            pl.mul_accumulate(&mut r[0][l], &a[0][l], &b[0][l]); pl.mul_accumulate(&mut r[1][l], &a[0][l], &b[1][l]);
            pl.mul_accumulate(&mut r[1][l], &a[1][l], &b[0][l]); pl.mul_accumulate(&mut r[2][l], &a[1][l], &b[1][l]);
            for i in 0..n { let (x0, x1, y0, y1) = (a[0][l][i] as u64, a[1][l][i] as u64, b[0][l][i] as u64, b[1][l][i] as u64);
                let (sx, sy) = ((x0 + x1) % qq, (y0 + y1) % qq);
                g[0][l][i] += mont(x0 * y0, q, qn); g[2][l][i] += mont(x1 * y1, q, qn); g[1][l][i] += mont(sx * sy, q, qn); } } }
        let mut bad = 0usize;
        for l in 0..ell { let qq = ps[l] as u64; let rmod = (1u64 << 32) % qq;
            for i in 0..n { let v0 = g[0][l][i] % qq; let v2 = g[2][l][i] % qq; let v1 = (g[1][l][i] % qq + 2 * qq - v0 - v2) % qq;
                for (k, v) in [(0, v0), (1, v1), (2, v2)] { if (v as u128 * rmod as u128 % qq as u128) as u64 != r[k][l][i] as u64 % qq { bad += 1; } } } }
        println!("fused kernel exactness vs reference: {} mismatches out of {}", bad, 3 * ell * n);
    }
    // Memory-bound ops on the same encrypted vectors: elementwise add (write a new ciphertext vector) and sum (accumulate).
    {
        let mut outv: Vec<Vec<Vec<u32>>> = (0..cts * 2).map(|_| (0..ell).map(|_| vec![0u32; n]).collect()).collect();
        let mut addv = || { for c in 0..cts { for part in 0..2 { for l in 0..ell { let q = ps[l];
            let (x, y, o) = (&xa[c][part][l], &yb[c][part][l], &mut outv[2 * c + part][l]);
            for i in 0..n { let s = x[i] + y[i]; o[i] = if s >= q { s - q } else { s }; } } } } };
        addv(); let t = Instant::now(); for _ in 0..reps { addv() } let da = t.elapsed().as_secs_f64() / reps as f64;
        let mut sacc: Vec<Vec<Vec<u64>>> = (0..2).map(|_| (0..ell).map(|_| vec![0u64; n]).collect()).collect();
        let mut sumv = || { for c in 0..cts { for part in 0..2 { for l in 0..ell { let (x, o) = (&xa[c][part][l], &mut sacc[part][l]);
            for i in 0..n { o[i] += x[i] as u64; } } } } };
        sumv(); let t = Instant::now(); for _ in 0..reps { sumv() } let dsu = t.elapsed().as_secs_f64() / reps as f64;
        println!("elementwise add: {:.2} ns/elem; sum (lazy u64, slot-sum left to client): {:.2} ns/elem", da * 1e9 / elems as f64, dsu * 1e9 / elems as f64);
    }
    // Relinearization with RNS-digit decomposition (dnum = ell, no special primes):
    // INTT c2 per limb; for each digit i, lift limb i to every limb j (reduce mod q_j) and NTT;
    // multiply-accumulate with the two key polynomials.
    let ksk: Vec<Vec<Vec<Vec<u32>>>> = (0..ell).map(|_| (0..2).map(|_| ps.iter().map(|&q| (0..n).map(|_| rnd(q)).collect()).collect()).collect()).collect();
    let c2: Vec<Vec<u32>> = ps.iter().map(|&q| (0..n).map(|_| rnd(q)).collect()).collect();
    let mut out: Vec<Vec<Vec<u32>>> = (0..2).map(|_| (0..ell).map(|_| vec![0u32; n]).collect()).collect();
    let mut relin = || {
        let mut coeff = c2.clone();
        for l in 0..ell { plans[l].inv(&mut coeff[l]); plans[l].normalize(&mut coeff[l]); }
        let mut buf = vec![0u32; n];
        for i in 0..ell {
            for j in 0..ell {
                let qj = ps[j];
                for (b, &x) in buf.iter_mut().zip(&coeff[i]) { *b = if x >= qj { x - qj } else { x }; }
                plans[j].fwd(&mut buf);
                plans[j].mul_accumulate(&mut out[0][j], &buf, &ksk[i][0][j]);
                plans[j].mul_accumulate(&mut out[1][j], &buf, &ksk[i][1][j]);
            }
        }
    };
    relin();
    let t = Instant::now(); for _ in 0..20 { relin() } let tr = t.elapsed().as_secs_f64() / 20.0;
    // Elementwise ct x ct with relin: tensor (4 mulacc per limb) + relin, per ciphertext.
    let mut tens = || { for l in 0..ell { let pl = &plans[l]; let (a, b) = (&xa[0], &yb[0]);
        pl.mul_accumulate(&mut acc[0][l], &a[0][l], &b[0][l]); pl.mul_accumulate(&mut acc[1][l], &a[0][l], &b[1][l]);
        pl.mul_accumulate(&mut acc[1][l], &a[1][l], &b[0][l]); pl.mul_accumulate(&mut acc[2][l], &a[1][l], &b[1][l]); } };
    let t = Instant::now(); for _ in 0..200 { tens() } let tt = t.elapsed().as_secs_f64() / 200.0;
    println!("relin (dnum=ell={ell}): {:.3} ms per ciphertext; tensor {:.3} ms; ct*ct+relin = {:.1} ns per element ({:.0} cycles)",
        tr * 1e3, tt * 1e3, (tr + tt) * 1e9 / n as f64, (tr + tt) * 3e9 / n as f64);
    // GSW external product at a single limb (ell = 1): RLWE (2 polys) times RGSW (2*d rows of 2 polys).
    // Cost: INTT both polys, base-B decomposition into d digits each, NTT the 2d digits, 4d mul-accs.
    {
        let d = 4usize; let bits = 8u32; // 4 digits of 8 bits (31-bit modulus)
        let pl = &plans[0]; let q = ps[0];
        let ct: Vec<Vec<u32>> = (0..2).map(|_| (0..n).map(|_| rnd(q)).collect()).collect();
        let gsw: Vec<Vec<Vec<u32>>> = (0..2 * d).map(|_| (0..2).map(|_| (0..n).map(|_| rnd(q)).collect()).collect()).collect();
        let mut o: Vec<Vec<u32>> = (0..2).map(|_| vec![0u32; n]).collect();
        let mut ext = || {
            let mut c = ct.clone();
            for part in 0..2 { pl.inv(&mut c[part]); pl.normalize(&mut c[part]); }
            let mut dig = vec![0u32; n];
            for part in 0..2 { for k in 0..d {
                for (x, &v) in dig.iter_mut().zip(&c[part]) { *x = (v >> (bits * k as u32)) & ((1 << bits) - 1); }
                pl.fwd(&mut dig);
                let row = &gsw[part * d + k];
                pl.mul_accumulate(&mut o[0], &dig, &row[0]); pl.mul_accumulate(&mut o[1], &dig, &row[1]);
            } }
        };
        ext();
        let t = Instant::now(); for _ in 0..50 { ext() } let te = t.elapsed().as_secs_f64() / 50.0;
        println!("GSW external product (ell=1, d={d}): {:.3} ms per ciphertext = {:.1} ns per element ({:.0} cycles); noise grows additively, no refresh",
            te * 1e3, te * 1e9 / n as f64, te * 3e9 / n as f64);
    }
    println!("(input data: {:.0} MB; one relinearization + EvalSum at the end are O(1) ciphertext ops, excluded)", (2 * cts * 2 * ell * n * 4) as f64 / 1e6);
}
