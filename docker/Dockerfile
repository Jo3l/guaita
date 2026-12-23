# syntax=docker/dockerfile:1.7
# Production image: nginx in front, Rust core inside and a static panel. Node only at build time.
#
# Multi-arch: amd64, arm64 and arm/v7 (32-bit, RouterOS). All three bases publish those
# platforms: rust:1-slim-bookworm and nginx:1.29-bookworm are Debian (glibc), so the core binary
# does not need musl or a cross toolchain; it is compiled under QEMU in CI.
ARG RUST_IMAGE=rust:1.100-slim-bookworm
ARG NODE_IMAGE=node:24-slim
ARG NGINX_IMAGE=nginx:1.29-bookworm
# nginx is compiled here, not taken from the Docker Hub tag: the library image lags behind and
# the 1.29 branch carries open advisories (HTTP/2 memory corruption, alias+try_files overflow,
# TLS 1.3 body loop). 1.30.8 is the patched stable release (>= 1.30.7).
ARG NGINX_VERSION=1.30.8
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

# ── nginx: compiled from source, pinned to a patched release ──────────────────────────────
# The module set is the one the render uses (ssl, http/2, realip, auth_request, stub_status,
# stream, gzip) plus --with-compat so the base image's dynamic modules stay ABI-loadable. mp4,
# dav and flv are left out on purpose: nothing renders them and they have a history of CVEs.
# HTTP/3 is left out because Debian's OpenSSL 3.0 cannot compile it and Guaita does not listen
# on QUIC. Built for the target platform, so arm/v7 keeps working.
FROM ${NGINX_IMAGE} AS nginx-build
ARG NGINX_VERSION
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        build-essential ca-certificates curl libpcre2-dev zlib1g-dev libssl-dev; \
    curl -fsSL -o /tmp/nginx.tar.gz "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz"; \
    tar -xzf /tmp/nginx.tar.gz -C /tmp; \
    cd "/tmp/nginx-${NGINX_VERSION}"; \
    ./configure \
        --prefix=/etc/nginx \
        --sbin-path=/usr/sbin/nginx \
        --modules-path=/usr/lib/nginx/modules \
        --conf-path=/etc/nginx/nginx.conf \
        --error-log-path=/var/log/nginx/error.log \
        --http-log-path=/var/log/nginx/access.log \
        --pid-path=/run/nginx.pid \
        --lock-path=/run/nginx.lock \
        --http-client-body-temp-path=/var/cache/nginx/client_temp \
        --http-proxy-temp-path=/var/cache/nginx/proxy_temp \
        --user=nginx \
        --group=nginx \
        --with-compat \
        --with-file-aio \
        --with-threads \
        --with-http_addition_module \
        --with-http_auth_request_module \
        --with-http_gunzip_module \
        --with-http_gzip_static_module \
        --with-http_realip_module \
        --with-http_ssl_module \
        --with-http_stub_status_module \
        --with-http_sub_module \
        --with-http_v2_module \
        --with-stream \
        --with-stream_realip_module \
        --with-stream_ssl_module \
        --with-stream_ssl_preread_module \
        --with-cc-opt='-O2 -g -fstack-protector-strong -Wformat -Werror=format-security -Wp,-D_FORTIFY_SOURCE=2 -fPIC' \
        --with-ld-opt='-Wl,-z,relro -Wl,-z,now -Wl,--as-needed -pie'; \
    make -j"$(nproc)"; \
    test "$(objs/nginx -v 2>&1)" = "nginx version: nginx/${NGINX_VERSION}"; \
    mkdir -p /out; \
    cp objs/nginx /out/nginx; \
    rm -rf /tmp/nginx.tar.gz "/tmp/nginx-${NGINX_VERSION}" /var/lib/apt/lists/*

# ── runtime: nginx from the official repository (1.29 ships `http2 on;`, stream and auth_basic) ──────
FROM ${NGINX_IMAGE} AS runtime
ARG TARGETARCH
ARG CLOUDFLARED_VERSION
ARG NGINX_VERSION

# cloudflared is the only third-party binary besides nginx (AGENTS.md): the core supervises it
# only when the user saves a tunnel token. It is downloaded for the target architecture so the
# multi-arch image (amd64, arm64, arm/v7) works out of the box.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends curl ca-certificates nftables; \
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
COPY --from=nginx-build /out/nginx /usr/sbin/nginx
COPY --from=panel /panel/.output/public/ /usr/share/guaita/panel/
COPY docker/entrypoint.sh /usr/local/bin/guaita-entrypoint
COPY docker/nginx.emergency.conf /etc/nginx/guaita-emergency.conf
RUN chmod 0755 /usr/local/bin/guaita-entrypoint \
    && mkdir -p /data/nginx/tmp/client_body /data/logs \
    && nginx -v 2>&1 | grep -qx "nginx version: nginx/${NGINX_VERSION}"

VOLUME ["/data"]
EXPOSE 80 443 8090
ENTRYPOINT ["/usr/local/bin/guaita-entrypoint"]
