FROM node:22-bookworm AS frontend
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run typecheck && node --experimental-strip-types tests/poll.mjs && npm run generate

FROM rust:1.85-bookworm AS backend
WORKDIR /src/backend
COPY backend/Cargo.toml backend/Cargo.lock ./
COPY backend/src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/backend/target \
    cargo test --release --locked && cargo build --release --locked \
    && cp target/release/ydcloud-platform /usr/local/bin/

FROM python:3.12-slim-bookworm AS runtime
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="ydcloud-platform" \
      org.opencontainers.image.description="Multi-tenant Ecloud/CMSS pure-protocol cloud desktop control plane" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.source="https://github.com/sdars/ydcloud-platform"
ENV PYTHONUNBUFFERED=1 \
    PORT=55088 \
    DATA_DIR=/data \
    PUBLIC_DIR=/app/public \
    PROTOCOL_ROOT=/app/protocol \
    CEM_SECRETS_PATH=/data/secrets/cem_env.json \
    RUST_LOG=info \
    TZ=Asia/Shanghai

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        tini \
        libdrm2 \
        libstdc++6 \
        libva-drm2 \
        libva-x11-2 \
        libva2 \
        libx11-6 \
        libx11-xcb1 \
        libxau6 \
        libxcb-dri3-0 \
        libxcb1 \
        libxdmcp6 \
        libxext6 \
        libxfixes3 \
        liblzma5 \
        libopus0 \
        zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir requests cryptography Pillow

WORKDIR /app
COPY protocol /app/protocol
COPY scripts/protocol-healthcheck.py /app/scripts/protocol-healthcheck.py
COPY --from=backend /usr/local/bin/ydcloud-platform /usr/local/bin/ydcloud-platform
COPY --from=frontend /src/frontend/.output/public /app/public

# Protocol payloads contain bytes and opaque diagnostic objects.  Keep the
# JSON boundaries and holder PID identity checks covered at image-build time
# so a future field addition cannot silently crash the long-lived holder.
RUN cd /app/protocol && python -B -m unittest discover -s tests -p 'test_*.py'

RUN mkdir -p /data/secrets
ENV PYTHONDONTWRITEBYTECODE=1

EXPOSE 55088
VOLUME ["/data"]
HEALTHCHECK --interval=60s --timeout=5s --start-period=20s --retries=3 \
  CMD ["ydcloud-platform", "--healthcheck"]
ENTRYPOINT ["tini", "--", "ydcloud-platform"]
