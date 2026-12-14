"""Cost model for packed-BGV execution of vectorized straight-line programs, using measured kernel
costs on this machine (ns per element, 1 core; see ../04-measurements.md).

A program is a list of SSA ops over length-n vectors: ('add', a, b), ('mulc', a) (plaintext scalar),
('mul', a, b) (encrypted x encrypted), ('sum', a) (reduce to scalar). Lazy relinearization: a
product stays degree-2 until it feeds a multiplication or a sum (rotation), then it is relinearized.
Depth: each ct x ct multiplication consumes one level; a refresh is charged every L levels.
"""
COST = {            # ns per element, tuned kernels (31-bit RNS, N=2^14)
    'add2': 1.0,    # degree-1 add: 2 polys x ell limbs, ~1.9 cyc/coeff/limb, memory bound
    'add3': 1.5,    # degree-2 add
    'mulc': 3.0,    # plaintext-scalar multiply (pointwise)
    'tensor': 16.0, # measured lazy tensor (17 ns incl. accumulate)
    'relin': 81.0,  # measured relin 1.33 ms / 16384
    'modswitch': 25.0,  # est. ~2*ell NTTs per ciphertext
    'refresh': 750.0,   # client-aided refresh (bandwidth bound) ~0.4-1 us/slot; CKKS boot would be ~3e5
}
NODE = {'add': 1.7, 'mulc': 1.7, 'mul': 2.2, 'sum': 3.5}  # ns per element, measured Node v24

def run(prog, L=3, refresh='client'):
    deg, lvl, fhe, node = {}, {}, 0.0, 0.0
    for name, op, *args in prog:
        if op == 'in':
            deg[name], lvl[name] = 1, 0; continue
        node += NODE[op if op in NODE else 'add']
        if op == 'add':
            a, b = args; d = max(deg[a], deg[b]); fhe += COST['add3' if d == 2 else 'add2']
            deg[name], lvl[name] = d, max(lvl[a], lvl[b])
        elif op == 'mulc':
            (a,) = args; fhe += COST['mulc']; deg[name], lvl[name] = deg[a], lvl[a]
        elif op in ('mul', 'sum'):
            for a in args:
                if deg[a] == 2: fhe += COST['relin'] + COST['modswitch']; deg[a] = 1
            if op == 'mul':
                a, b = args; fhe += COST['tensor']
                l = max(lvl[a], lvl[b]) + 1
                if l > L: fhe += COST['refresh']; l = 1
                deg[name], lvl[name] = 2, l
            else:
                deg[name], lvl[name] = 1, lvl[args[0]]
    return fhe, node

def matvec_row(k):  # one output of y = W x with encrypted W and x: k products summed
    p = [('x%d' % i, 'in') for i in range(k)] + [('w%d' % i, 'in') for i in range(k)]
    p += [('p0', 'mul', 'x0', 'w0')]
    for i in range(1, k): p += [('p%d' % i, 'mul', 'x%d' % i, 'w%d' % i), ('s%d' % i, 'add', 's%d' % (i - 1) if i > 1 else 'p0', 'p%d' % i)]
    p += [('out', 'sum', 's%d' % (k - 1))]
    return p

def horner(d):      # polynomial in encrypted x with encrypted coefficients, degree d
    p = [('x', 'in')] + [('c%d' % i, 'in') for i in range(d + 1)] + [('a0', 'add', 'c%d' % d, 'c%d' % d)]
    for i in range(1, d + 1): p += [('m%d' % i, 'mul', 'a%d' % (i - 1), 'x'), ('a%d' % i, 'add', 'm%d' % i, 'c%d' % (d - i))]
    return p

def affine_stream(k):  # k rounds of y = a*y + b with plaintext a, b
    p = [('y0', 'in'), ('b', 'in')]
    for i in range(1, k + 1): p += [('t%d' % i, 'mulc', 'y%d' % (i - 1)), ('y%d' % i, 'add', 't%d' % i, 'b')]
    return p

if __name__ == '__main__':
    for name, prog in [('matvec row k=64 (enc W, enc x)', matvec_row(64)), ('Horner degree 8 (enc coeffs)', horner(8)),
                       ('Horner degree 32', horner(32)), ('affine stream 32 rounds', affine_stream(32))]:
        f, n = run(prog)
        print(f"{name:34s} fhe={f:8.1f} ns/elem  node={n:6.1f} ns/elem  slowdown vs Node = {f / n:6.1f}x")
