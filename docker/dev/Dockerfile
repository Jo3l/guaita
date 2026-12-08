# Development environment: nginx + Rust toolchain + cargo-watch in a single container,
# same as production (ADR 0006). The code is mounted from the repo.
FROM rust:1.100-slim-bookworm

ARG TARGETARCH
ARG CLOUDFLARED_VERSION=2026.11.2

ENV DEBIAN_FRONTEND=noninteractive \
    CARGO_TERM_COLOR=always

# nginx from the official stable repo, pinned to the 1.30 branch: Debian's (1.22) lacks
# `http2 on;`, and 1.30.7+ is where the open advisories of the 1.29 branch are fixed, so
# development runs the same version the production image compiles.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates gnupg \
    && curl -fsSL https://nginx.org/keys/nginx_signing.key \
        | gpg --dearmor -o /usr/share/keyrings/nginx-archive-keyring.gpg \
    && printf 'deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] http://nginx.org/packages/debian bookworm nginx\n' \
        > /etc/apt/sources.list.d/nginx.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        nginx=1.30.8-1~bookworm procps less vim-tiny iproute2 gettext-base nftables \
    && rm -rf /var/lib/apt/lists/*

# Same optional tunnel binary as production, so the panel can start it in development.
RUN set -eux; \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "$arch" in \
        amd64|arm64) ;; \
        arm|armhf) arch=armhf ;; \
        *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /usr/local/bin/cloudflared \
        "https://github.com/cloudflare/cloudflared/releases/download/${CLOUDFLARED_VERSION}/cloudflared-linux-${arch}"; \
    chmod 0755 /usr/local/bin/cloudflared; \
    cloudflared --version

# clippy and rustfmt are part of the quality gate (AGENTS.md); the image toolchain does
# not ship them and `rustup component add` is lost on every container recreation.
RUN rustup component add clippy rustfmt \
    && cargo install cargo-watch --locked

COPY docker/dev/entrypoint.sh /usr/local/bin/guaita-dev-entrypoint
RUN chmod +x /usr/local/bin/guaita-dev-entrypoint

WORKDIR /src
CMD ["/usr/local/bin/guaita-dev-entrypoint"]
