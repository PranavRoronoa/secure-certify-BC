# SecureCertify backend (Node.js / Express API).
#
# NOTE: build context is the REPOSITORY ROOT, not server/. The server's runtime
# dependencies (express, mongoose, cors, jsonwebtoken, multer, ws, bcryptjs …)
# are declared in the root package.json and the entrypoint is run from the repo
# root as `node server/index.js`, so both the root manifest and the server/
# directory must be in scope. Build via docker-compose, which sets this up.
#
#   docker build -f server/Dockerfile -t securecertify-backend .

# ---- Stage 1: install production dependencies --------------------------------
FROM node:20-alpine AS deps
WORKDIR /app
# Only the manifests, so this layer caches until dependencies actually change.
COPY package.json package-lock.json ./
# Deterministic, production-only install from the lockfile.
RUN npm ci --omit=dev

# ---- Stage 2: runtime --------------------------------------------------------
FROM node:20-alpine AS runtime
ENV NODE_ENV=production \
    PORT=3001
WORKDIR /app

# curl is used by the container HEALTHCHECK below.
RUN apk add --no-cache curl

COPY --from=deps /app/node_modules ./node_modules
COPY package.json package-lock.json ./
COPY server ./server

# Writable uploads directory (mounted as a volume in docker-compose for
# persistence). Owned by the unprivileged runtime user.
RUN mkdir -p /app/uploads \
    && chown -R node:node /app

# Drop root.
USER node

EXPOSE 3001

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=5 \
    CMD curl -fsS http://localhost:3001/health || exit 1

CMD ["node", "server/index.js"]
