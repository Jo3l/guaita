# syntax=docker/dockerfile:1.7
# Production image: nginx in front, Rust core inside and a static panel. Node only at build time.
#
# Multi-arch: amd64, arm64 and arm/v7 (32-bit, RouterOS). All three bases publish those
# platforms: rust:1-slim-bookworm and nginx:1.29-bookworm are Debian (glibc), so the core binary
# does not need musl or a cross toolchain; it is compiled under QEMU in CI.
ARG RUST_IMAGE=rust:1.100-slim-bookworm
ARG NODE_IMAGE=node:24-slim
ARG NGINX_IMAGE=nginx:1.29-bookworm
# Outbound tunnel for installations behind CGNAT. Apache-2.0, official builds.
ARG CLOUDFLARED_VERSION=2026.11.2

# ── panel: Nuxt generates static files (no SSR, no Node at runtime) ────────────────────────────
# It runs on the runner platform: the result does not depend on the architecture.
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS panel
WORKDIR /panel
COPY panel/package.json panel/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY panel/ ./
RUN npm run generate

# ── core: release binary, with a cached dependency layer ─────────────────────────────────
FROM ${RUST_IMAGE} AS core
WORKDIR /src
COPY core/Cargo.toml core/Cargo.lock ./
# Builds the dependencies with an empty main: if only the code changes, this layer is reused.
# The stub is deleted afterwards (src and binary): it must not survive the real COPY.
RUN mkdir -p src \
    && printf 'fn main() {}\n' > src/main.rs \
    && : > src/lib.rs \
    && cargo build --release --locked \
    && rm -rf src target/release/guaita
COPY core/ ./
# The repo sources arrive with the checkout mtime, older than the stub: they are touched so cargo
# really rebuilds, and the binary size confirms it is not the stub (345 KB).
RUN find src -name '*.rs' -exec touch {} + \
    && cargo build --release --locked \
    && strip target/release/guaita \
    && test "$(stat -c%s target/release/guaita)" -gt 2000000

# ── runtime: nginx from the official repository (1.29 ships `http2 on;`, stream and auth_basic) ──────
FROM ${NGINX_IMAGE} AS runtime
ARG TARGETARCH
ARG CLOUDFLARED_VERSION

# cloudflared is the only third-party binary besides nginx (AGENTS.md): the core supervises it
# only when the user saves a tunnel token. It is downloaded for the target architecture so the
# multi-arch image (amd64, arm64, arm/v7) works out of the box.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends curl ca-certificates; \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "$arch" in \
        amd64|arm64) ;; \
        arm|armhf) arch=armhf ;; \
        *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /usr/local/bin/cloudflared \
        "https://github.com/cloudflare/cloudflared/releases/download/${CLOUDFLARED_VERSION}/cloudflared-linux-${arch}"; \
    chmod 0755 /usr/local/bin/cloudflared; \
    rm -rf /var/lib/apt/lists/*; \
    cloudflared --version
# curl stays: it is a few hundred KB, keeps the classic CA bundle explicit (the core verifies
# https upstreams with the system roots) and is the only way to debug a tunnel from inside.

ENV GUAITA_DATA_DIR=/data \
    GUAITA_API_ADDR=127.0.0.1:3080 \
    GUAITA_SOCK=/data/guaita.sock \
    GUAITA_ADMIN_PORT=8090 \
    GUAITA_HOSTS_PORT=80 \
    GUAITA_HTTPS_PORT=443 \
    GUAITA_PANEL_DIR=/usr/share/guaita/panel \
    RUST_LOG=guaita=info,info

COPY --from=core /src/target/release/guaita /usr/local/bin/guaita
COPY --from=panel /panel/.output/public/ /usr/share/guaita/panel/
COPY docker/entrypoint.sh /usr/local/bin/guaita-entrypoint
COPY docker/nginx.emergency.conf /etc/nginx/guaita-emergency.conf
RUN chmod 0755 /usr/local/bin/guaita-entrypoint \
    && mkdir -p /data/nginx/tmp/client_body /data/logs

VOLUME ["/data"]
EXPOSE 80 443 8090
ENTRYPOINT ["/usr/local/bin/guaita-entrypoint"]
