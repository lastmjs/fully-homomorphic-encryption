"""Attack on Hriljac (arXiv 2011.03779) curve-encoded groups of order p.

Encoding: t in F_p  ->  theta(rho(t)) in F_p^n, where rho is a linear immersion of the
line and theta is a secret tame automorphism lambda1 o tau o lambda2 of degree d per layer.
Each coordinate of the encoding is a univariate polynomial in t of degree e <= d^(n-1).

The attacker uses only the encodings of known multiples k*P0, which the public group
law provides via double-and-add. Here we generate them with the secret, which yields the
same values. The attack:
  1. interpolate f_1(t) from e+1 points;
  2. find the roots of f_1(t) - X_1 and keep the root consistent with every coordinate.
Its cost is poly(e). e is bounded by the degree of the public group law, so the attack is
polynomial in the size of the public key.
"""
import random, sys
from sympy import Poly, symbols, GF, interpolate
from sympy.polys.galoistools import gf_from_int_poly
from sympy.polys.domains import ZZ

p = int(sys.argv[1]) if len(sys.argv) > 1 else 2**31 - 1
n = int(sys.argv[2]) if len(sys.argv) > 2 else 4
d = int(sys.argv[3]) if len(sys.argv) > 3 else 2
rng = random.Random(1)
t = symbols('t')
F = GF(p)

def rand_inv_matrix(n):
    import sympy
    while True:
        M = sympy.Matrix(n, n, lambda i, j: rng.randrange(p))
        if M.det() % p: return M

def secret_param():
    # rho(t) = a*t + b (linear immersion), then lambda2, tau (triangular), lambda1
    a = [rng.randrange(1, p) for _ in range(n)]; b = [rng.randrange(p) for _ in range(n)]
    L1, L2 = rand_inv_matrix(n), rand_inv_matrix(n)
    # tau_i = random polynomial of degree <= d in x_0..x_{i-1}
    from itertools import combinations_with_replacement
    taus = []
    for i in range(n):
        terms = []
        for deg in range(1, d + 1):
            for mono in combinations_with_replacement(range(i), deg):
                terms.append((rng.randrange(p), mono))
        taus.append(terms)
    def enc_poly():
        x = [Poly(a[i] * t + b[i], t, domain=F) for i in range(n)]
        x = [sum((Poly(int(L2[i, j]), t, domain=F) * x[j] for j in range(n)), Poly(0, t, domain=F)) for i in range(n)]
        y = []
        for i in range(n):
            acc = x[i]
            for c, mono in taus[i]:
                m = Poly(c, t, domain=F)
                for j in mono: m = m * y[j] if j < len(y) else m * x[j]
                acc = acc + m
            y.append(acc)
        z = [sum((Poly(int(L1[i, j]), t, domain=F) * y[j] for j in range(n)), Poly(0, t, domain=F)) for i in range(n)]
        return z
    return enc_poly()

def evalv(polys, v): return [int(P.eval(v)) % p for P in polys]

secret = secret_param()
e = max(P.degree() for P in secret)
print(f"p={p} n={n} d={d}  encoding degree e={e}")

# Attacker's data: encodings of k*P0 for k = 1..e+1. P0 = Enc(t0) for an unknown t0, so
# Enc(k*P0) = Enc(k*t0). Interpolating in k gives g_i(k) = f_i(k*t0).
t0 = rng.randrange(1, p)
pts = [(k, evalv(secret, k * t0 % p)) for k in range(1, e + 2)]
def lagrange_modp(xs, ys):
    res = Poly(0, t, modulus=p)
    for j, (xj, yj) in enumerate(zip(xs, ys)):
        num = Poly(1, t, modulus=p); den = 1
        for m, xm in enumerate(xs):
            if m != j:
                num = num * Poly(t - xm, t, modulus=p); den = den * (xj - xm) % p
        res = res + num * (yj * pow(den, -1, p) % p)
    return res
xs = [k for k, _ in pts]
g = [lagrange_modp(xs, [v[i] for _, v in pts]) for i in range(n)]

# Challenge: X = Enc(s*t0) for unknown s. Recover s, the discrete log w.r.t. P0.
s_true = rng.randrange(p)
X = evalv(secret, s_true * t0 % p)
cand = g[0] - Poly(X[0], t, modulus=p)
roots = []
for fac, _ in cand.factor_list()[1]:
    if fac.degree() == 1:
        c = fac.all_coeffs(); roots.append((-int(c[1]) * pow(int(c[0]), -1, p)) % p)
ok = [r for r in roots if all(int(g[i].eval(r)) % p == X[i] for i in range(n))]
print("recovered discrete log:", ok, " true:", s_true, " success:", ok == [s_true])
