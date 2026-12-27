#!/usr/bin/env bash
# Starts the core (with hot reload) and nginx with the config the core generates.
# If the core never writes it, the emergency template is used so the panel is not lost.
set -euo pipefail

DATA="${GUAITA_DATA_DIR:-/data}"
TMPL="${GUAITA_NGINX_TEMPLATE:-/etc/nginx/guaita-dev.conf.tmpl}"
CONF="${GUAITA_NGINX_CONF:-/data/nginx/nginx.conf}"

export ADMIN_PORT="${ADMIN_PORT:-8090}"
export API_PORT="${API_PORT:-3080}"
export PANEL_PORT="${PANEL_PORT:-3000}"

mkdir -p /data/nginx/tmp/{client_body,proxy,fastcgi,uwsgi,scgi} /data/logs

# A hard stop (or a crash) leaves nginx's stub_status socket and pid file behind. nginx then
# refuses to start with "Address already in use", so runtime state is discarded before starting.
rm -f /data/nginx/status.sock /data/nginx/nginx.pid

echo "▸ core under cargo watch (rebuilds on save)"
cargo watch --quiet --why --delay 0.3 -x run &
WATCH_PID=$!

trap 'kill "$WATCH_PID" ${NGINX_PID:-} 2>/dev/null; wait "$WATCH_PID" ${NGINX_PID:-} 2>/dev/null || true' EXIT INT TERM

echo "▸ waiting for the core to write $CONF"
for _ in $(seq 1 90); do
  [ -f "$CONF" ] && break
  sleep 0.5
done

if [ ! -f "$CONF" ]; then
  echo "▸ no config from the core: emergency template"
  envsubst '${ADMIN_PORT} ${API_PORT} ${PANEL_PORT}' < "$TMPL" > "$CONF"
fi

nginx -c "$CONF" -t
echo "▸ nginx up (:$ADMIN_PORT panel, hosts by Host)"
nginx -c "$CONF" -g 'daemon off;' &
NGINX_PID=$!

wait "$WATCH_PID" || true
echo "▸ cargo watch exited; stopping nginx"
