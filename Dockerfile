FROM node:22-bookworm AS frontend
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run generate

FROM rust:1.85-bookworm AS backend
WORKDIR /src/backend
COPY backend/Cargo.toml backend/Cargo.lock ./
# create dummy main for dependency caching if needed
COPY backend/src ./src
RUN cargo build --release

FROM python:3.12-slim-bookworm AS runtime
ARG VERSION=dev
LABEL org.opencontainers.image.title="ydcloud-platform" \
      org.opencontainers.image.description="Multi-tenant Ecloud/CMSS pure-protocol cloud desktop control plane" \
      org.opencontainers.image.version="${VERSION}" \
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
COPY --from=backend /src/backend/target/release/ydcloud-platform /usr/local/bin/ydcloud-platform
COPY --from=frontend /src/frontend/.output/public /app/public

# Protocol payloads contain bytes and opaque diagnostic objects.  Keep the
# JSON boundaries and holder PID identity checks covered at image-build time
# so a future field addition cannot silently crash the long-lived holder.
RUN cd /app/protocol && python -m unittest discover -s tests -p 'test_*.py'

RUN mkdir -p /data/secrets

EXPOSE 55088
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:55088/api/health', timeout=3)"
ENTRYPOINT ["tini", "--", "ydcloud-platform"]
