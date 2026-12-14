"""Scalar-kernel distinguisher for the fixed-T hidden-permutation-with-noise (HPN) problem
of Canetti-Holmgren-Richelson (TCC 2017, Sec. 5), at toy parameters.

Query: z <- F^m, curve gamma(s) = z + sum_{j=1..t} c_j s^j, points x_s = gamma(s), s = 1..k.
y_s = pi(x_s) for s in T (fixed for all queries, |T| = r), y_s uniform in F^m otherwise.
Attack: unknowns v[s][y] in F_p for s in [k], y in F^m. Each query adds sum_s v[s][y_s] = 0.
Random queries: the solution space is {v[s][y] = c_s, sum c_s = 0} (dim k-1).
Real queries: extra solutions v[s][y] = lambda_s * h(pi^{-1}(y)), with h affine-linear and
lambda supported on T and annihilating polynomials of degree <= t on T (needs r >= t + 2).
"""
import random, sys

def rank_mod_p(rows, ncols, p):
    rank, piv_rows = 0, []
    basis = {}  # pivot col -> row (reduced)
    for row in rows:
        r = row[:]
        for c in range(ncols):
            if r[c] % p:
                if c in basis:
                    b = basis[c]; f = r[c]
                    r = [(x - f * y) % p for x, y in zip(r, b)]
                else:
                    inv = pow(r[c], p - 2, p); r = [(x * inv) % p for x in r]
                    basis[c] = r; rank += 1
                    break
    return rank

def trial(p, m, t, k, r, Q, real, rng):
    pts = [tuple((i // p**j) % p for j in range(m)) for i in range(p**m)]
    idx = {x: i for i, x in enumerate(pts)}
    perm = list(range(p**m)); rng.shuffle(perm)
    T = set(rng.sample(range(k), r))
    ncols = k * p**m
    rows = []
    for _ in range(Q):
        z = [rng.randrange(p) for _ in range(m)]
        cs = [[rng.randrange(p) for _ in range(m)] for _ in range(t)]
        row = [0] * ncols
        for s in range(1, k + 1):
            if real and (s - 1) in T:
                x = tuple((z[d] + sum(cs[j][d] * pow(s, j + 1, p) for j in range(t))) % p for d in range(m))
                y = perm[idx[x]]
            else:
                y = rng.randrange(p**m)
            row[(s - 1) * p**m + y] = (row[(s - 1) * p**m + y] + 1) % p
        rows.append(row)
    return ncols - rank_mod_p(rows, ncols, p)  # nullity

if __name__ == "__main__":
    p, m, t, k, r = (int(a) for a in sys.argv[1:6]) if len(sys.argv) > 5 else (11, 2, 2, 10, 6)
    Q = int(sys.argv[6]) if len(sys.argv) > 6 else int(1.5 * k * p**m)
    rng = random.Random(1)
    print(f"p={p} m={m} t={t} k={k} |T|={r} queries={Q} unknowns={k*p**m}")
    for real in (False, True):
        ns = [trial(p, m, t, k, r, Q, real, rng) for _ in range(3)]
        print(("real HPN " if real else "uniform  "), "nullity:", ns, "(trivial = k-1 =", k - 1, ")")


def nullspace_mod_p(rows, ncols, p):
    """Reduced row echelon form, then a basis of the right kernel."""
    piv = {}  # col -> fully reduced row
    for row in rows:
        r = row[:]
        for c, b in piv.items():
            if r[c]: f = r[c]; r = [(x - f * y) % p for x, y in zip(r, b)]
        nz = next((c for c in range(ncols) if r[c]), None)
        if nz is None: continue
        inv = pow(r[nz], p - 2, p); r = [(x * inv) % p for x in r]
        for c in piv:
            b = piv[c]
            if b[nz]: f = b[nz]; piv[c] = [(x - f * y) % p for x, y in zip(b, r)]
        piv[nz] = r
    free = [c for c in range(ncols) if c not in piv]
    basis = []
    for fcol in free:
        v = [0] * ncols; v[fcol] = 1
        for c, b in piv.items(): v[c] = (-b[fcol]) % p
        basis.append(v)
    return basis


def recover_T(p, m, t, k, r, Q, seed=7):
    """Generate real HPN queries, return (true T, recovered T): coordinates on which some kernel
    vector is non-constant."""
    rng = random.Random(seed)
    pts = [tuple((i // p**j) % p for j in range(m)) for i in range(p**m)]
    idx = {x: i for i, x in enumerate(pts)}
    perm = list(range(p**m)); rng.shuffle(perm)
    T = sorted(rng.sample(range(k), r))
    n = p**m; rows = []
    for _ in range(Q):
        z = [rng.randrange(p) for _ in range(m)]
        cs = [[rng.randrange(p) for _ in range(m)] for _ in range(t)]
        row = [0] * (k * n)
        for s in range(1, k + 1):
            if (s - 1) in T:
                x = tuple((z[d] + sum(cs[j][d] * pow(s, j + 1, p) for j in range(t))) % p for d in range(m))
                y = perm[idx[x]]
            else:
                y = rng.randrange(n)
            row[(s - 1) * n + y] = (row[(s - 1) * n + y] + 1) % p
        rows.append(row)
    ker = nullspace_mod_p(rows, k * n, p)
    found = sorted({s for v in ker for s in range(k) if len(set(v[s * n:(s + 1) * n])) > 1})
    return T, found
