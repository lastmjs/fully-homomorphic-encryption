# Deploying the keyless FHE server

The server (`examples/server.js`) never holds a secret key. It receives evaluation keys and ciphertexts, computes, and returns ciphertexts. Your app (the key holder) compiles the program, keeps the key, and talks to the server over HTTP: `SegClient.connect(url)`.

## Build the image

```bash
cd runtime/node-addon && FHE_CPU=x86-64-v3 OUT=fhe31_portable.node ./build31.sh
```

```bash
cd runtime && docker build -f deploy/Dockerfile -t fhe-server .
```

- `x86-64-v3` targets any x86-64 CPU with AVX2: current Intel and AMD instances (c7i, c7a, m7i, …). Graviton (ARM) is not supported; the kernels are AVX2.
- The base image is `public.ecr.aws/lambda/nodejs:24` (Amazon Linux 2023, glibc 2.34) run as a plain long-lived process, not as a Lambda function.
- The addon is linked to load on glibc ≥ 2.34. Tested 2026-12-14: the image above serves the example app exactly, plain, masked and packed, with token auth.

## Run

```bash
docker run -p 8080:8080 -e FHE_TOKEN="$(openssl rand -hex 32)" fhe-server
```

Environment variables:

| variable | default | meaning |
|---|---|---|
| `FHE_TOKEN` | none (no auth) | every request needs `Authorization: Bearer <token>`. **Set it.** |
| `UV_THREADPOOL_SIZE` | 4 | worker threads for FHE operations; about the vCPU count |
| `MAX_LKEYS` | 8 | key sets held (oldest evicted); each is tens of MB, more with packed rotation keys |
| `MAX_MASKS` | 48 | unused masked-upload masks held per key set |
| `MAX_PREPARED` | 4 | packed masks prepared ahead per key set (~50 MB each) |
| `MAX_SESSIONS` | 16 | concurrent runs |
| `DATA_DIR` | `~/.fhe-columns` | encrypted column store (0700) |

Client side (your app):

```js
const app = compileJS(premium, { inputs: { age: [16, 99], income: [0, 3000], claims: [0, 9] } });
const remote = await new SegClient(app, { packed: true }).connect('https://fhe.example.com', { headers: { authorization: `Bearer ${token}` } });
const results = await remote.run([ages, incomes, claims]);
```

- `{ packed: true }`: one ciphertext per small request (≤ `packRows()` rows); best for one record at a time.
- `{ masked: true }` plus `remote.prepare(rows)` ahead of time: bulk batches with a few bits per value online.
- Both, with `prepare(1)` after each request: ~110 bytes and ~35 ms of server time per one-record request.

## On AWS (not done here: needs your account and your go-ahead)

1. Push the image to ECR.
2. Run it on ECS/Fargate or on an EC2 instance (compute-optimized, 4–8 vCPU, 8–16 GB).
3. Put it behind an ALB with an ACM certificate: **TLS is required**, because the token and the evaluation keys travel in requests.
4. Keep the security group closed except to the ALB.

Keys live in server memory: a restart means the client uploads them again (`connect` does).

## What the server learns, and what it can do

- **Learns:** nothing about values (RLWE, 128-bit parameters: ≤ 438 bits of modulus at N = 2^14). It does see sizes, row counts, timing and the program.
- **Can do:** return wrong results. Nothing here authenticates the computation.
  - It can also mount reaction attacks: if it sees how your app *behaves* after decrypting deliberately malformed results, it can learn key bits over many queries.
  - Treat decrypted results as untrusted when the server is not, and rotate keys (new `connect`) regularly.
- **Masked uploads:** each mask is single-use, enforced on both sides. Never reuse a mask's secret.
