// CRT wrapper: two bgv31 addons with 30-bit plaintext primes t1, t2 give exact results modulo t1*t2 (≈ 2^60),
// centered to (-t1*t2/2, t1*t2/2]. Every operation runs on both; totals are recombined with BigInt CRT.
const A = require('./fhe31_t1.node'), B = require('./fhe31_t2.node');
const T1 = 1073643521n, T2 = 1073479681n, M = T1 * T2;
const modpow = (b, e, m) => { let r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; } return r; };
const inv1 = modpow(T1 % T2, T2 - 2n, T2); // T1^{-1} mod T2
const crt = (r1, r2) => { // r1 mod T1, r2 mod T2 (centered inputs ok)
  const a = ((BigInt(r1) % T1) + T1) % T1, b = ((BigInt(r2) % T2) + T2) % T2;
  let x = a + T1 * ((((b - a) % T2 + T2) % T2) * inv1 % T2); if (x > M / 2n) x -= M; return x;
};
module.exports = {
  init() { A.init(); B.init(); },
  encrypt(v) { return [A.encrypt(v), B.encrypt(v)]; },
  add([a1, b1], [a2, b2]) { return [A.add(a1, a2), B.add(b1, b2)]; },
  sum([a, b]) { return [A.sum(a), B.sum(b)]; },
  dot([a1, b1], [a2, b2]) { return [A.dot(a1, a2), B.dot(b1, b2)]; },
  decryptTotal([a, b]) { return crt(A.decryptTotal(a), B.decryptTotal(b)); }, // BigInt
};
