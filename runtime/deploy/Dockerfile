# Keyless FHE server image (examples/server.js) on Amazon Linux 2023 with Node 24.
# Build the portable addon first (any AVX2 x86-64 server):
#   cd runtime/node-addon && FHE_CPU=x86-64-v3 OUT=fhe31_portable.node ./build31.sh
# then from runtime/:  docker build -f deploy/Dockerfile -t fhe-server .
# Run:  docker run -p 8080:8080 -e FHE_TOKEN=<a long random token> fhe-server   (see deploy/README.md)
FROM public.ecr.aws/lambda/nodejs:24
WORKDIR /srv/fhe
COPY package.json ./
COPY node_modules/acorn ./node_modules/acorn
COPY node-addon/*.js ./node-addon/
COPY node-addon/fhe31_portable.node ./node-addon/fhe31.node
COPY examples/server.js ./examples/server.js
ENV HOST=0.0.0.0 PORT=8080 UV_THREADPOOL_SIZE=4
EXPOSE 8080
ENTRYPOINT ["node", "examples/server.js"]
