# Development environment: nginx + Rust toolchain + cargo-watch in a single container,
# same as production (ADR 0006). The code is mounted from the repo.
FROM rust:1.100-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    CARGO_TERM_COLOR=always

# nginx from the official repo, pinned to the 1.29 branch per the plan: Debian's (1.22) lacks
# `http2 on;` and opening HTTP/2 on it leaves the listener without HTTP/1.1.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates gnupg \
    && curl -fsSL https://nginx.org/keys/nginx_signing.key \
        | gpg --dearmor -o /usr/share/keyrings/nginx-archive-keyring.gpg \
    && printf 'deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] http://nginx.org/packages/mainline/debian bookworm nginx\n' \
        > /etc/apt/sources.list.d/nginx.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        nginx=1.29.8-1~bookworm procps less vim-tiny iproute2 gettext-base \
    && rm -rf /var/lib/apt/lists/*

# clippy and rustfmt are part of the quality gate (AGENTS.md); the image toolchain does
# not ship them and `rustup component add` is lost on every container recreation.
RUN rustup component add clippy rustfmt \
    && cargo install cargo-watch --locked

COPY docker/dev/entrypoint.sh /usr/local/bin/guaita-dev-entrypoint
RUN chmod +x /usr/local/bin/guaita-dev-entrypoint

WORKDIR /src
CMD ["/usr/local/bin/guaita-dev-entrypoint"]
