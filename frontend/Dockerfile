# SecureCertify frontend (React + Vite) served by Nginx.
#
# NOTE: build context is the REPOSITORY ROOT, not frontend/. The React/Vite
# toolchain and all UI dependencies are declared in the root package.json
# (frontend/package.json only adds jsqr); Vite resolves node_modules from the
# parent directory at build time. Build via docker-compose.
#
#   docker build -f frontend/Dockerfile -t securecertify-frontend .

# ---- Stage 1: build the static SPA -------------------------------------------
FROM node:20-alpine AS build
WORKDIR /app

# API base URL baked into the bundle at build time. Empty string => requests go
# to the same origin, where Nginx (below) reverse-proxies them to the backend.
# Override with: docker build --build-arg VITE_API_URL=https://api.example.com
ARG VITE_API_URL=""
ENV VITE_API_URL=$VITE_API_URL

# Install ALL dependencies (dev deps included — vite, tailwind, etc. are needed
# to build). Root manifests first for layer caching.
COPY package.json package-lock.json ./
RUN npm ci

# Frontend source and its own manifest/lockfile.
COPY frontend ./frontend

# The frontend has a few of its own dependencies (e.g. jsqr) declared in
# frontend/package.json; install them alongside the root toolchain. Vite then
# resolves imports from both node_modules trees.
RUN npm --prefix frontend ci

# Produce the optimized production build (frontend/dist).
RUN npm --prefix frontend run build

# ---- Stage 2: serve with Nginx ----------------------------------------------
FROM nginx:1.27-alpine AS runtime

# SPA + reverse-proxy configuration.
COPY frontend/nginx.conf /etc/nginx/conf.d/default.conf

# Static assets from the build stage.
COPY --from=build /app/frontend/dist /usr/share/nginx/html

EXPOSE 80

# 127.0.0.1, never `localhost`: inside this image `localhost` resolves only to
# the IPv6 loopback ::1, while nginx listens on IPv4 0.0.0.0:80, so a
# `localhost` healthcheck fails with "connection refused" on a perfectly
# healthy container.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -q --spider http://127.0.0.1/ || exit 1

CMD ["nginx", "-g", "daemon off;"]
