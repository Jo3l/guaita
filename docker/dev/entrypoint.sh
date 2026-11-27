#!/usr/bin/env bash
# Arranca el core (con recarga en caliente) y nginx con la configuracion que genera el core.
# Si el core no llega a escribirla, se usa la plantilla de emergencia para no perder el panel.
set -euo pipefail

DATA="${GUAITA_DATA_DIR:-/data}"
TMPL="${GUAITA_NGINX_TEMPLATE:-/etc/nginx/guaita-dev.conf.tmpl}"
CONF="${GUAITA_NGINX_CONF:-/data/nginx/nginx.conf}"

export ADMIN_PORT="${ADMIN_PORT:-8090}"
export API_PORT="${API_PORT:-3080}"
export PANEL_PORT="${PANEL_PORT:-3000}"

mkdir -p /data/nginx/tmp/{client_body,proxy,fastcgi,uwsgi,scgi} /data/logs

echo "▸ core con cargo watch (se recompila al guardar)"
cargo watch --quiet --why --delay 0.3 -x run &
WATCH_PID=$!

trap 'kill "$WATCH_PID" ${NGINX_PID:-} 2>/dev/null; wait "$WATCH_PID" ${NGINX_PID:-} 2>/dev/null || true' EXIT INT TERM

echo "▸ esperando a que el core escriba $CONF"
for _ in $(seq 1 90); do
  [ -f "$CONF" ] && break
  sleep 0.5
done

if [ ! -f "$CONF" ]; then
  echo "▸ sin config del core: plantilla de emergencia"
  envsubst '${ADMIN_PORT} ${API_PORT} ${PANEL_PORT}' < "$TMPL" > "$CONF"
fi

nginx -c "$CONF" -t
echo "▸ nginx arriba (:$ADMIN_PORT panel, hosts por Host)"
nginx -c "$CONF" -g 'daemon off;' &
NGINX_PID=$!

wait "$WATCH_PID" || true
echo "▸ cargo watch terminó; parando nginx"
