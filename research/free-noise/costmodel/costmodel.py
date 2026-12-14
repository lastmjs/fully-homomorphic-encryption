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

def paterson_stockmeyer(d, plain_coeffs=True):
    """Degree-d polynomial: baby steps x^1..x^k (k ~ sqrt d), giant steps in y = x^k.
    Inner blocks are linear combinations of baby steps (plaintext coeffs -> mulc+add, no relin)."""
    import math
    k = max(1, int(math.isqrt(d)))
    m = (d + 1 + k - 1) // k
    p = [('x1', 'in')]
    for i in range(2, k + 1):
        a, b = 'x%d' % (i // 2), 'x%d' % (i - i // 2)
        p.append(('x%d' % i, 'mul', a, b))
    blocks = []
    for j in range(m):
        acc = None
        for i in range(1, k):
            t = 'b%d_%d' % (j, i); p.append((t, 'mulc', 'x%d' % i))
            if acc is None: acc = t
            else: p.append((t + 's', 'add', acc, t)); acc = t + 's'
        blocks.append(acc or 'x1')
    # Horner in y = x^k over blocks
    cur = blocks[-1]
    for j in range(m - 2, -1, -1):
        p.append(('g%d' % j, 'mul', cur, 'x%d' % k)); p.append(('h%d' % j, 'add', 'g%d' % j, blocks[j])); cur = 'h%d' % j
    return p

def horner_plain(d):  # Horner with plaintext coefficients: chain of ct x ct (x) and mulc
    p = [('x', 'in'), ('a0', 'mulc', 'x')]
    for i in range(1, d): p += [('m%d' % i, 'mul', 'a%d' % (i - 1), 'x'), ('a%d' % i, 'mulc', 'm%d' % i)]
    return p

if __name__ == '__main__':
    print('--- plaintext-coefficient polynomials (typical: activations, approximations) ---')
    for d in (8, 32, 128):
        for name, prog in [('Horner', horner_plain(d)), ('Paterson-Stockmeyer', paterson_stockmeyer(d))]:
            f, n = run(prog)
            node_d = 2 * d * 1.7
            print(f"deg {d:4d} {name:20s} fhe={f:8.1f} ns/elem  vs Node Horner ({node_d:.0f} ns) = {f / node_d:6.1f}x")

def ps_tree(d):
    """PS with baby steps x^1..x^k and giant steps combined as a balanced tree:
    blocks B_0..B_{m-1}; level t pairs (B_{2i} + B_{2i+1} * Y_t) with Y_t = (x^k)^(2^t)."""
    import math
    k = max(1, int(math.isqrt(d))); m = (d + 1 + k - 1) // k
    p = [('x1', 'in')]
    for i in range(2, k + 1): p.append(('x%d' % i, 'mul', 'x%d' % (i // 2), 'x%d' % (i - i // 2)))
    blocks = []
    for j in range(m):
        acc = None
        for i in range(1, k):
            t = 'b%d_%d' % (j, i); p.append((t, 'mulc', 'x%d' % i))
            if acc is None: acc = t
            else: p.append((t + 's', 'add', acc, t)); acc = t + 's'
        blocks.append(acc or 'x1')
    Y, t = 'x%d' % k, 0
    while len(blocks) > 1:
        nb = []
        for i in range(0, len(blocks), 2):
            if i + 1 < len(blocks):
                g = 'T%d_%d' % (t, i); p += [(g, 'mul', blocks[i + 1], Y), (g + 'a', 'add', g, blocks[i])]; nb.append(g + 'a')
            else: nb.append(blocks[i])
        blocks = nb
        if len(blocks) > 1: p.append(('Y%d' % (t + 1), 'mul', Y, Y)); Y = 'Y%d' % (t + 1)
        t += 1
    return p

if __name__ == '__main__':
    for d in (32, 128, 512, 2048):
        f, _ = run(ps_tree(d)); node_d = 2 * d * 1.7
        print(f"deg {d:5d} PS-tree fhe={f:9.1f} ns/elem  vs Node Horner = {f / node_d:5.1f}x")
