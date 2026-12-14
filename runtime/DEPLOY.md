# Deploying the FHE server (not yet done; needs your AWS account and approval)

**Model.** Single user. The key stays on your machine (the client). The server holds no key and sees only ciphertexts.

## Steps (EC2, Ubuntu 24.04, x86-64 with AVX2; e.g. c7i.large)
1. Install the toolchain: `build-essential`, Rust (`rustup`), Node 24.
2. Clone the repo. Vendor `external/tfhe-rs/tfhe-ntt` (the backend's NTT dependency; `external/` isn't committed) and the cargo registry, or allow crates.io.
3. Build: `runtime/node-addon/build31.sh` (optionally `BGV_FEATURES=ell2`, or `tbig` for 30-bit totals).
   - **Build on the instance type you deploy to** (`-C target-cpu=native`), or drop that flag.
4. Run `PORT=8080 HOST=0.0.0.0 node runtime/examples/server.js` under a process manager. Put TLS in front of it (ALB or Caddy).
5. On your machine: `FHE_URL=https://your-host node runtime/examples/client.js 16`.

## Security notes
- TLS protects transport. **FHE ciphertexts are malleable:** authenticate uploads (TLS client auth or a MAC) if the network or uploader is untrusted.
- The server can compute anything it likes on the ciphertexts. If you need assurance it computed the *requested* function, that is verifiable computation, which is out of scope here.
- Request bodies are capped (`MAX_BODY`). Deserialization validates parameters and coefficient ranges.
