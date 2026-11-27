# Entorno de desarrollo: nginx + toolchain Rust + cargo-watch en un solo contenedor,
# igual que produccion (ADR 0006). El codigo se monta desde el repo.
FROM rust:1.94-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    CARGO_TERM_COLOR=always

# nginx del repo oficial, fijado a la rama 1.29 del plan: la de Debian (1.22) no tiene
# `http2 on;` y en ella abrir HTTP/2 deja el listener sin HTTP/1.1.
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

# clippy y rustfmt forman parte de la puerta de calidad (AGENTS.md); el toolchain de la imagen
# no los trae y `rustup component add` se pierde en cada recreación del contenedor.
RUN rustup component add clippy rustfmt \
    && cargo install cargo-watch --locked

COPY docker/dev/entrypoint.sh /usr/local/bin/guaita-dev-entrypoint
RUN chmod +x /usr/local/bin/guaita-dev-entrypoint

WORKDIR /src
CMD ["/usr/local/bin/guaita-dev-entrypoint"]
