# The componentwise lens: AND needs a public, non-affine, CRT-respecting map

*Research log, 2026-12-14.*

## The reformulation
In Route B′ the ciphertext group is G ≅ G_{q₁} × G_{q₂}: the plaintext sits in the G_{q₂} component and randomness in G_{q₁}. The decomposition is hidden, since splitting G requires factoring N. A homomorphic AND is a public map Φ: G × G → G that:
- (i) **respects the hidden decomposition** (acts componentwise), so that the plaintext output depends only on the plaintext inputs;
- (ii) acts on G_{q₂}, restricted to the bit encodings {1, g₂}², as AND, which is non-affine.

So we need a **publicly computable, componentwise, non-affine** map on a group with hidden CRT structure. Restricting the domain to bit encodings doesn't help. The G_{q₁} components of the inputs are uniform, so Φ must be componentwise on all of G_{q₁} × G_{q₁}, whatever it does there.

**Inventory of publicly computable componentwise operations over a hidden CRT structure:**

| Operation | Componentwise? | Non-affine? | Why it fails |
|---|---|---|---|
| Group law (and words in it) | yes | no | affine |
| Ring operations mod N (residue encoding) | yes | yes | encodings are residues, so gcd(c, N) leaks (C10) |
| Polynomial maps on Z_N, then a character decryption | yes | yes | Weil (Thm 12): χ∘f is equidistributed |
| Jacobi / power-residue symbols via reciprocity | yes (product of local characters) | yes | outputs ±1 only, and still Weil |
| Elliptic-curve or abelian-variety group laws over Z_N | yes | no (affine on points) | x-coordinates go back to Z_N (Weil, gcd) |
| Element order, gcd(c − 1, N) | yes | yes | that *is* the decryption; hard to compute (good) or it leaks |
| Bilinear pairings (BGN) | yes | yes | output in G_T, one level only (note 09) |

**Pattern:** every public, componentwise, non-affine operation known lands in one of three places: a different group (pairings), a leak (gcd), or the decryption itself (order). This is the "easy CDH without easy DL" gap seen from another side.

## Three more candidates

### C13. Canonical OBDD ciphertexts
- **Construction:** a ciphertext is the canonical ordered BDD of a Boolean function f of the secret key bits s, with Dec = f(s). AND and XOR are the OBDD apply operation: exact, canonical, no noise.
- **Dead twice:**
  - (a) Growth: apply multiplies widths, so compact classes aren't closed.
  - (b) The ciphertext reveals f, so labelled samples f_i(s) = b_i form a system for a point s. That is a hidden maximal ideal (Polly Cracker over F₂), solved by Gröbner bases or linear algebra (B2).

### C14. Hilbert-symbol pairing
- **Idea:** square classes a ∈ K^*/K^{*2} with the Hilbert symbol (a, b) give a natural bilinear map into Br(K)[2] (classes of quaternion algebras). This is an AND-like operation on F₂-spaces.
- **Dead (lift-back):**
  - The target is a different group. Brauer classes are determined by ramification sets, and computing those needs factorization of a and b.
  - There is no natural map Br(K)[2] → K^*/K^{*2} back to level 1 (note 09).

### C15. Restriction to bit encodings
See the reformulation above: dead, because the G_{q₁} randomness forces componentwise behaviour on all of G.

## Alternative paradigms, recorded for the user's end goal (not FHE)
- **Two-server secure computation** (secret sharing across two non-colluding clouds) is noise-free, with near-native local compute and one communication round per AND layer. It needs a non-collusion assumption, which FHE avoids.
- **Garbled circuits** are noise-free and AES-speed per gate, but one-time, and the client does work comparable to the server's. That gives no outsourcing.
- These show that "noise-free and fast" is achievable once a second party or preprocessing is allowed. **The single-server, non-interactive requirement of FHE is what forces door 1.**
