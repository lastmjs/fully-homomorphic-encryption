//! ChaCha20 block function (RFC 8439 §2.3), used as a PRG to expand 32-byte seeds into uniform masks.
#[inline(always)]
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]); s[d] ^= s[a]; s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]); s[b] ^= s[c]; s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]); s[d] ^= s[a]; s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]); s[b] ^= s[c]; s[b] = s[b].rotate_left(7);
}
pub fn block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u32; 16] {
    let mut st = [0u32; 16];
    st[0] = 0x61707865; st[1] = 0x3320646e; st[2] = 0x79622d32; st[3] = 0x6b206574;
    for i in 0..8 { st[4 + i] = u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap()) }
    st[12] = counter;
    for i in 0..3 { st[13 + i] = u32::from_le_bytes(nonce[4 * i..4 * i + 4].try_into().unwrap()) }
    let mut w = st;
    for _ in 0..10 { qr(&mut w, 0, 4, 8, 12); qr(&mut w, 1, 5, 9, 13); qr(&mut w, 2, 6, 10, 14); qr(&mut w, 3, 7, 11, 15);
                     qr(&mut w, 0, 5, 10, 15); qr(&mut w, 1, 6, 11, 12); qr(&mut w, 2, 7, 8, 13); qr(&mut w, 3, 4, 9, 14); }
    for i in 0..16 { w[i] = w[i].wrapping_add(st[i]) }
    w
}
/// 8 consecutive blocks (counters ctr..ctr+8) computed lane-parallel (auto-vectorizes to AVX2 with
/// target-cpu=native). Output is identical to calling `block` eight times.
fn block8(key: &[u8; 32], ctr: u32, nonce: &[u8; 12], out: &mut [u32; 128]) {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))] { unsafe { block8_avx2(key, ctr, nonce, out) } }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))] { block8_generic(key, ctr, nonce, out) }
}
/// AVX2: the 16 state words of 8 blocks as 16 vectors (lane = block); rotations by 16 and 8 are byte shuffles.
#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
#[target_feature(enable = "avx2")]
unsafe fn block8_avx2(key: &[u8; 32], ctr: u32, nonce: &[u8; 12], out: &mut [u32; 128]) {
    use core::arch::x86_64::*;
    let k: [u32; 8] = core::array::from_fn(|i| u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap()));
    let nn: [u32; 3] = core::array::from_fn(|i| u32::from_le_bytes(nonce[4 * i..4 * i + 4].try_into().unwrap()));
    let c = [0x61707865u32, 0x3320646e, 0x79622d32, 0x6b206574];
    let mut init = [_mm256_setzero_si256(); 16];
    for i in 0..4 { init[i] = _mm256_set1_epi32(c[i] as i32) } for i in 0..8 { init[4 + i] = _mm256_set1_epi32(k[i] as i32) }
    init[12] = _mm256_add_epi32(_mm256_set1_epi32(ctr as i32), _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7));
    for i in 0..3 { init[13 + i] = _mm256_set1_epi32(nn[i] as i32) }
    let r16 = _mm256_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
    let r8 = _mm256_setr_epi8(3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14, 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);
    let mut w = init;
    macro_rules! qr { ($a:expr, $b:expr, $c:expr, $d:expr) => {
        w[$a] = _mm256_add_epi32(w[$a], w[$b]); w[$d] = _mm256_shuffle_epi8(_mm256_xor_si256(w[$d], w[$a]), r16);
        w[$c] = _mm256_add_epi32(w[$c], w[$d]); { let x = _mm256_xor_si256(w[$b], w[$c]); w[$b] = _mm256_or_si256(_mm256_slli_epi32(x, 12), _mm256_srli_epi32(x, 20)); }
        w[$a] = _mm256_add_epi32(w[$a], w[$b]); w[$d] = _mm256_shuffle_epi8(_mm256_xor_si256(w[$d], w[$a]), r8);
        w[$c] = _mm256_add_epi32(w[$c], w[$d]); { let x = _mm256_xor_si256(w[$b], w[$c]); w[$b] = _mm256_or_si256(_mm256_slli_epi32(x, 7), _mm256_srli_epi32(x, 25)); }
    } }
    for _ in 0..10 { qr!(0, 4, 8, 12); qr!(1, 5, 9, 13); qr!(2, 6, 10, 14); qr!(3, 7, 11, 15);
                     qr!(0, 5, 10, 15); qr!(1, 6, 11, 12); qr!(2, 7, 8, 13); qr!(3, 4, 9, 14); }
    // out[lane * 16 + i] = word i of block lane: transpose 16 vectors of 8 lanes
    let mut t = [[0u32; 8]; 16];
    for i in 0..16 { _mm256_storeu_si256(t[i].as_mut_ptr() as *mut __m256i, _mm256_add_epi32(w[i], init[i])) }
    for lane in 0..8 { for i in 0..16 { out[lane * 16 + i] = t[i][lane] } }
}
#[allow(dead_code)]
fn block8_generic(key: &[u8; 32], ctr: u32, nonce: &[u8; 12], out: &mut [u32; 128]) {
    let mut init = [[0u32; 8]; 16];
    let k: [u32; 8] = core::array::from_fn(|i| u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap()));
    let nn: [u32; 3] = core::array::from_fn(|i| u32::from_le_bytes(nonce[4 * i..4 * i + 4].try_into().unwrap()));
    let c = [0x61707865u32, 0x3320646e, 0x79622d32, 0x6b206574];
    for lane in 0..8 { for i in 0..4 { init[i][lane] = c[i] } for i in 0..8 { init[4 + i][lane] = k[i] }
        init[12][lane] = ctr.wrapping_add(lane as u32); for i in 0..3 { init[13 + i][lane] = nn[i] } }
    let mut w = init;
    #[inline(always)] fn qr8(s: &mut [[u32; 8]; 16], a: usize, b: usize, c: usize, d: usize) {
        for l in 0..8 { s[a][l] = s[a][l].wrapping_add(s[b][l]); s[d][l] = (s[d][l] ^ s[a][l]).rotate_left(16); }
        for l in 0..8 { s[c][l] = s[c][l].wrapping_add(s[d][l]); s[b][l] = (s[b][l] ^ s[c][l]).rotate_left(12); }
        for l in 0..8 { s[a][l] = s[a][l].wrapping_add(s[b][l]); s[d][l] = (s[d][l] ^ s[a][l]).rotate_left(8); }
        for l in 0..8 { s[c][l] = s[c][l].wrapping_add(s[d][l]); s[b][l] = (s[b][l] ^ s[c][l]).rotate_left(7); }
    }
    for _ in 0..10 { qr8(&mut w, 0, 4, 8, 12); qr8(&mut w, 1, 5, 9, 13); qr8(&mut w, 2, 6, 10, 14); qr8(&mut w, 3, 7, 11, 15);
                     qr8(&mut w, 0, 5, 10, 15); qr8(&mut w, 1, 6, 11, 12); qr8(&mut w, 2, 7, 8, 13); qr8(&mut w, 3, 4, 9, 14); }
    for lane in 0..8 { for i in 0..16 { out[lane * 16 + i] = w[i][lane].wrapping_add(init[i][lane]) } }
}
/// Stream of u32 words from (key, nonce), counter from 0 (RFC 8439 keystream order).
pub struct Stream { key: [u8; 32], nonce: [u8; 12], ctr: u32, buf: [u32; 128], pos: usize }
impl Stream {
    pub fn new(key: [u8; 32], nonce: [u8; 12]) -> Self { Stream { key, nonce, ctr: 0, buf: [0; 128], pos: 128 } }
    #[inline(always)] pub fn next(&mut self) -> u32 {
        if self.pos == 128 { assert!(self.ctr <= u32::MAX - 8, "stream exhausted"); block8(&self.key, self.ctr, &self.nonce, &mut self.buf); self.ctr += 8; self.pos = 0 }
        let v = self.buf[self.pos]; self.pos += 1; v }
    /// Uniform in [0, q) by rejection (same rule as the OS-randomness path). For q > 2^30, x % q is at most
    /// three conditional subtractions (x < 2^32 < 4q), so no division.
    #[inline(always)] pub fn below(&mut self, q: u32) -> u32 { let lim = u32::MAX - rem_small(u32::MAX, q); // no division for q > 2^30
        loop { let x = self.next(); if x < lim { return rem_small(x, q) } } }
}
impl Stream {
    /// The next out.len() keystream words (the same words `next` would give), copied 8 blocks at a time.
    pub fn fill_raw(&mut self, out: &mut [u32]) { let mut k = 0;
        while k < out.len() {
            if self.pos == 128 { assert!(self.ctr <= u32::MAX - 8, "stream exhausted"); block8(&self.key, self.ctr, &self.nonce, &mut self.buf); self.ctr += 8; self.pos = 0 }
            let take = (128 - self.pos).min(out.len() - k); out[k..k + take].copy_from_slice(&self.buf[self.pos..self.pos + take]); self.pos += take; k += take; } }
    /// out[i] uniform in [0, q), the same values as calling `below(q)` out.len() times (same keystream, same
    /// rejections), generated 8 blocks at a time.
    /// Keystream words consumed so far.
    pub fn words_used(&self) -> u64 { self.ctr as u64 * 16 - (128 - self.pos as u64) * (self.ctr > 0) as u64 }
    pub fn fill_below(&mut self, q: u32, out: &mut [u32]) {
        let lim = u32::MAX - rem_small(u32::MAX, q); let mut k = 0;
        while k < out.len() {
            if self.pos == 128 { assert!(self.ctr <= u32::MAX - 8, "stream exhausted"); block8(&self.key, self.ctr, &self.nonce, &mut self.buf); self.ctr += 8; self.pos = 0 }
            let take = (128 - self.pos).min(out.len() - k); // words available; rejections may need more
            let mut w = self.pos; let end = self.pos + take;
            while w < end && k < out.len() { let x = self.buf[w]; w += 1; if x < lim { out[k] = rem_small(x, q); k += 1 } }
            self.pos = w;
        }
    }
}
/// x mod q without division when q > 2^30 (else falls back to %). Bit-identical to x % q.
#[inline(always)] pub fn rem_small(mut x: u32, q: u32) -> u32 {
    if q <= (1 << 30) { return x % q }
    // branch-free (x >= q is a coin flip for q near 2^31): min(x, x - q) subtracts exactly when x >= q
    x = x.min(x.wrapping_sub(q)); x = x.min(x.wrapping_sub(q)); x.min(x.wrapping_sub(q))
}
#[cfg(test)]
mod t {
    #[test] fn rfc8439_2_3_2() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce = [0, 0, 0, 0x09, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        let out = super::block(&key, 1, &nonce);
        let want = [0xe4e7f110u32, 0x15593bd1, 0x1fdd0f50, 0xc47120a3, 0xc7f4d1c7, 0x0368c033, 0x9aaa2204, 0x4e6cd4c3,
                    0x466482d2, 0x09aa9f07, 0x05d7c214, 0xa2028bd9, 0xd19c12b5, 0xb94e16de, 0xe883d0cb, 0x4e3c50a2];
        assert_eq!(out, want);
        // 8-lane path produces the same keystream as the scalar block function
        let mut b8 = [0u32; 128]; super::block8(&key, 1, &nonce, &mut b8); assert_eq!(b8[..16], want);
        for j in 0..8 { assert_eq!(b8[16 * j..16 * j + 16], super::block(&key, 1 + j as u32, &nonce)) }
        { let q = 2147352577u32; let mut a = super::Stream::new(key, nonce); let mut b = super::Stream::new(key, nonce); let mut v = vec![0u32; 1000]; a.fill_below(q, &mut v[..333]); a.fill_below(q, &mut v[333..]);
          for i in 0..1000 { assert_eq!(v[i], b.below(q)) } }
        let mut st = super::Stream::new(key, nonce); for c in 0..20u32 { let b = super::block(&key, c, &nonce); for i in 0..16 { assert_eq!(st.next(), b[i]) } }
        for x in [0u32, 5, (1 << 31) - 1, 1 << 31, u32::MAX, 3_000_000_000] { for q in [1_073_643_521u32, 2_147_352_577] { assert_eq!(super::rem_small(x, q), x % q) } }
    }
}
