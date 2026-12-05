#!/bin/sh
# Production startup: the core is in charge (it writes the config and reloads) and nginx serves
# the static panel and the vhosts. If the core never writes the config, a minimal template kicks
# in so the panel stays reachable.
set -eu

DATA="${GUAITA_DATA_DIR:-/data}"
CONF="${GUAITA_NGINX_CONF:-/data/nginx/nginx.conf}"
ADMIN_PORT="${GUAITA_ADMIN_PORT:-8090}"
API_ADDR="${GUAITA_API_ADDR:-127.0.0.1:3080}"
API_PORT="${API_ADDR##*:}"
CORE="${GUAITA_CORE:-/usr/local/bin/guaita}"

mkdir -p "$DATA/nginx/tmp/client_body" "$DATA/nginx/tmp/proxy" "$DATA/nginx/tmp/fastcgi" \
         "$DATA/nginx/tmp/uwsgi" "$DATA/nginx/tmp/scgi" "$DATA/logs"

# A hard kill (SIGKILL: what a container manager sends after its grace period) leaves nginx's
# pid file and the stub_status socket behind. nginx then dies with "Address already in use", and
# `nginx -s reload` would HUP whatever recycled that pid — the core, on a fresh container. Both
# are runtime state, not configuration: they are discarded before the first start.
rm -f "$DATA/nginx/status.sock" "$DATA/nginx/nginx.pid"

cleanup() {
    [ -n "${CORE_PID:-}" ] && kill -TERM "$CORE_PID" 2>/dev/null || true
    [ -n "${NGINX_PID:-}" ] && kill -TERM "$NGINX_PID" 2>/dev/null || true
}
trap cleanup INT TERM

echo "▸ core"
"$CORE" &
CORE_PID=$!

# The core writes the config before listening; this allows plenty of headroom on a slow CPU.
i=0
while [ ! -f "$CONF" ] && [ "$i" -lt 120 ]; do
    if ! kill -0 "$CORE_PID" 2>/dev/null; then
        echo "▸ core exited without writing $CONF"
        break
    fi
    sleep 0.5
    i=$((i + 1))
done

if [ ! -f "$CONF" ]; then
    echo "▸ core did not write $CONF: emergency template"
    sed -e "s|__ADMIN_PORT__|$ADMIN_PORT|g" -e "s|__API_PORT__|$API_PORT|g" \
        /etc/nginx/guaita-emergency.conf > "$CONF"
fi

nginx -c "$CONF" -t
echo "▸ nginx (panel on :$ADMIN_PORT, HTTP/HTTPS hosts)"
nginx -c "$CONF" -g 'daemon off;' &
NGINX_PID=$!

wait "$CORE_PID"
echo "▸ core exited; stopping nginx"
cleanup
