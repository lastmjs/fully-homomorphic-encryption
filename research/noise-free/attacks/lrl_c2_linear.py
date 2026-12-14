"""Theorem 11 attack on Leonardi-Ruiz-Lopez encryption with G = H = K = C_2^lambda.

arXiv 2302.12867 (Section 6) proposes C_2^lambda as a candidate that might be classically secure.
Ciphertexts are vectors in F_2^(2*lambda). Encryptions of 0 are sums of public-key pairs,
so they lie in the span S of the public key. An encryption of 1 is that plus (0, tau),
and (0, tau) is not in S because every element of S decrypts to 0.
Deciding the bit is therefore membership in S, which Gaussian elimination answers.
"""
import random, sys
import numpy as np
lam = int(sys.argv[1]) if len(sys.argv) > 1 else 256
m = int(sys.argv[2]) if len(sys.argv) > 2 else 2 * lam
rng = np.random.default_rng(7)

def rand_mat(r, c): return rng.integers(0, 2, (r, c), dtype=np.uint8)

# Secret: phi: G->H linear (lam x lam), psi: H->K linear with tau not in ker(psi).
phi = rand_mat(lam, lam)
psi = rand_mat(lam, lam)
psi[:, : lam // 2] = 0                      # give psi a nontrivial kernel
while True:
    tau = rand_mat(lam, 1)[:, 0]
    if (psi @ tau % 2).any(): break
# Sample h from ker(psi): kernel vectors here are the vectors supported on the first lam//2 coordinates.
def sample_ker():
    v = np.zeros(lam, np.uint8); v[: lam // 2] = rng.integers(0, 2, lam // 2); return v
gs = [rand_mat(lam, 1)[:, 0] for _ in range(m)]
pk = [np.concatenate([g, (phi @ g + sample_ker()) % 2]) for g in gs]

def enc(beta):
    w = rng.integers(0, 2, m).astype(bool)
    c = np.zeros(2 * lam, np.uint8)
    for i in np.nonzero(w)[0]: c ^= pk[i]
    if beta: c[lam:] ^= tau
    return c

def dec(c):  # legitimate decryption, used to check the scheme is correct
    g, h = c[:lam], c[lam:]
    return int(((psi @ ((phi @ g) % 2)) % 2 ^ (psi @ h) % 2).any())

# Attacker: row-reduce the span of pk over F_2, then test membership.
def rref_basis(vecs):
    basis = []  # list of (pivot, vec)
    for v in vecs:
        v = v.copy()
        for p, b in basis:
            if v[p]: v ^= b
        nz = np.nonzero(v)[0]
        if len(nz): basis.append((nz[0], v))
    return basis
B = rref_basis(pk)
def in_span(c):
    v = c.copy()
    for p, b in B:
        if v[p]: v ^= b
    return not v.any()

trials, correct, deccheck = 200, 0, 0
for _ in range(trials):
    beta = int(rng.integers(0, 2)); c = enc(beta)
    deccheck += dec(c) == beta
    guess = 0 if in_span(c) else 1
    correct += guess == beta
print(f"lambda={lam} m={m} span dim={len(B)}  scheme correct {deccheck}/{trials}  attack correct {correct}/{trials}")
