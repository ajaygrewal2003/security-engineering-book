# syntax=docker/dockerfile:1.7
# PATCHED Dockerfile: pinned digests, multi-stage, BuildKit secret mount, .dockerignore,
# distroless runtime, non-root numeric USER, no secrets in ENV/ARG/layers.

FROM node:20.17-bookworm-slim@sha256:2f9a3c1e5b7d9f0a2c4e6a8b0d2f4a6c8e0b2d4f6a8c0e2b4d6f8a0c2e4b6d8f AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc \
    npm ci --omit=dev
COPY src/ ./src/

FROM gcr.io/distroless/nodejs20-debian12:nonroot@sha256:7c4a2e6b8d0f2a4c6e8a0b2d4f6a8c0e2b4d6f8a0c2e4b6d8f0a2c4e6b8d0f2a
WORKDIR /app
COPY --from=build --chown=65532:65532 /src /app
USER 65532:65532
EXPOSE 3000
CMD ["src/server.js"]
