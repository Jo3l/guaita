# syntax=docker/dockerfile:1.7
# Imagen de producción: nginx delante, core Rust dentro y panel estático. Node solo en el build.
#
# Multi-arch: amd64, arm64 y arm/v7 (32 bits, RouterOS). Las tres bases publican esas
# plataformas: rust:1-slim-bookworm y nginx:1.29-bookworm son Debian (glibc), así que el binario
# del core no necesita musl ni toolchain cruzada; se compila bajo QEMU en CI.
ARG RUST_IMAGE=rust:1.94-slim-bookworm
ARG NODE_IMAGE=node:24-slim
ARG NGINX_IMAGE=nginx:1.29-bookworm

# ── panel: Nuxt genera estáticos (sin SSR, sin Node en ejecución) ────────────────────────────
# Corre en la plataforma del runner: el resultado no depende de la arquitectura.
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS panel
WORKDIR /panel
COPY panel/package.json panel/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY panel/ ./
RUN npm run generate

# ── core: binario release, con capa de dependencias cacheada ─────────────────────────────────
FROM ${RUST_IMAGE} AS core
WORKDIR /src
COPY core/Cargo.toml core/Cargo.lock ./
# Compila las dependencias con un main vacío: si solo cambia el código, esta capa se reutiliza.
# El stub se borra después (src y binario): no puede sobrevivir al COPY real.
RUN mkdir -p src \
    && printf 'fn main() {}\n' > src/main.rs \
    && : > src/lib.rs \
    && cargo build --release --locked \
    && rm -rf src target/release/guaita
COPY core/ ./
# Las fuentes del repo llegan con el mtime del checkout, más viejo que el stub: se tocan para que
# cargo recompile de verdad, y el tamaño del binario confirma que no es el stub (345 KB).
RUN find src -name '*.rs' -exec touch {} + \
    && cargo build --release --locked \
    && strip target/release/guaita \
    && test "$(stat -c%s target/release/guaita)" -gt 2000000

# ── runtime: nginx del repositorio oficial (1.29 trae `http2 on;`, stream y auth_basic) ──────
FROM ${NGINX_IMAGE} AS runtime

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
