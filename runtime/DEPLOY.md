# Deploying the FHE server (not yet done; needs your AWS account and approval)

**Model.** Single user. The key stays on your machine (the client). The server holds no key and sees only ciphertexts.

## Steps (EC2, Ubuntu 24.04, x86-64 with AVX2; e.g. c7i.large)
1. Install the toolchain: `build-essential`, Rust (`rustup`), Node 24.
2. Clone the repo. Vendor `external/tfhe-rs/tfhe-ntt` (the backend's NTT dependency; `external/` isn't committed) and the cargo registry, or allow crates.io.
3. Build: `runtime/node-addon/build31.sh` (optionally `BGV_FEATURES=ell2`, or `tbig` for 30-bit totals).
   - **Build on the instance type you deploy to** (`-C target-cpu=native`), or drop that flag.
4. Run `FHE_TOKEN=<long random secret> DATA_DIR=/var/lib/fhe PORT=8080 HOST=0.0.0.0 node runtime/examples/server.js` under a process manager. Put TLS in front of it (ALB or Caddy). Without `FHE_TOKEN`, anyone who can reach the port can use or overwrite the column store.
5. On your machine: `FHE_TOKEN=<same secret> FHE_URL=https://your-host node runtime/examples/client.js 16`. Save your key with `client.saveKey(path)` and keep it off the server.

## Security notes
- TLS protects transport. **FHE ciphertexts are malleable:** authenticate uploads (TLS client auth or a MAC) if the network or uploader is untrusted.
- The server can compute anything it likes on the ciphertexts. If you need assurance it computed the *requested* function, that is verifiable computation, which is out of scope here.
- Limits: `MAX_BODY` (request bytes, default 256 MiB), `MAX_SESSIONS` (concurrent /run programs, default 16), `MAX_NODES` (plan size, default 2000), `MAX_STORE` (column store bytes, default 8 GiB).
- Memory: ciphertext buffers come from a pool that keeps freed memory for reuse (huge pages, no page faults), so RSS stays at its peak. Size the instance for the largest working set, or set `FHE_POOL=0` (slower) to return memory to the OS.
- Native addons use experimental Node-API (basic finalizers), so rebuild them (`npm run build:all`) for each Node major version.
- Request bodies are capped (`MAX_BODY`). Deserialization validates parameters and coefficient ranges.

## Leveled routes
`/leveled/keys` holds a plan and its evaluation keys in memory. The evaluation key is about 1–5 MiB; Galois keys, needed only if the plan uses `sum`, are 14–75 MiB. `MAX_LKEYS` (default 8) bounds how many key sets are held; the oldest is evicted. Size the instance's memory to match, and keep `MAX_BODY` above the Galois key size. Runs count against `MAX_SESSIONS` like `/run`. The server never receives a secret key.
Stored leveled inputs (`PUT /leveled/col/<name>`, `.blv` files in `DATA_DIR`) count against `MAX_STORE`. A one-hot input over k values is k ciphertexts per 16384 elements, about 0.5 MiB each at L = 2–3.
Leveled runs use the libuv pool: set `UV_THREADPOOL_SIZE` to the instance's vCPU count (default 4). Leave `FHE_THREADS` at 1 unless runs are few and large.
