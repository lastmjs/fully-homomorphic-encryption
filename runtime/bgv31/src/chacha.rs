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
/// Stream of u32 words from (key, nonce), counter from 0.
pub struct Stream { key: [u8; 32], nonce: [u8; 12], ctr: u32, buf: [u32; 16], pos: usize }
impl Stream {
    pub fn new(key: [u8; 32], nonce: [u8; 12]) -> Self { Stream { key, nonce, ctr: 0, buf: [0; 16], pos: 16 } }
    pub fn next(&mut self) -> u32 { if self.pos == 16 { self.buf = block(&self.key, self.ctr, &self.nonce); self.ctr = self.ctr.checked_add(1).expect("stream exhausted"); self.pos = 0 } let v = self.buf[self.pos]; self.pos += 1; v }
    /// Uniform in [0, q) by rejection (same rule as the OS-randomness path).
    pub fn below(&mut self, q: u32) -> u32 { let lim = u32::MAX - u32::MAX % q; loop { let x = self.next(); if x < lim { return x % q } } }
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
    }
}
