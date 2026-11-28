#!/bin/sh
# Arranque de producción: el core manda (escribe la config y recarga) y nginx sirve el panel
# estático y los vhosts. Si el core no llega a escribir la config, entra una plantilla mínima
# para que el panel siga siendo alcanzable.
set -eu

DATA="${GUAITA_DATA_DIR:-/data}"
CONF="${GUAITA_NGINX_CONF:-/data/nginx/nginx.conf}"
ADMIN_PORT="${GUAITA_ADMIN_PORT:-8090}"
API_ADDR="${GUAITA_API_ADDR:-127.0.0.1:3080}"
API_PORT="${API_ADDR##*:}"
CORE="${GUAITA_CORE:-/usr/local/bin/guaita}"

mkdir -p "$DATA/nginx/tmp/client_body" "$DATA/nginx/tmp/proxy" "$DATA/nginx/tmp/fastcgi" \
         "$DATA/nginx/tmp/uwsgi" "$DATA/nginx/tmp/scgi" "$DATA/logs"

cleanup() {
    [ -n "${CORE_PID:-}" ] && kill -TERM "$CORE_PID" 2>/dev/null || true
    [ -n "${NGINX_PID:-}" ] && kill -TERM "$NGINX_PID" 2>/dev/null || true
}
trap cleanup INT TERM

echo "▸ core"
"$CORE" &
CORE_PID=$!

# El core escribe la config antes de escuchar; se le da margen de sobra en una CPU lenta.
i=0
while [ ! -f "$CONF" ] && [ "$i" -lt 120 ]; do
    if ! kill -0 "$CORE_PID" 2>/dev/null; then
        echo "▸ el core terminó sin escribir $CONF"
        break
    fi
    sleep 0.5
    i=$((i + 1))
done

if [ ! -f "$CONF" ]; then
    echo "▸ el core no escribió $CONF: plantilla de emergencia"
    sed -e "s|__ADMIN_PORT__|$ADMIN_PORT|g" -e "s|__API_PORT__|$API_PORT|g" \
        /etc/nginx/guaita-emergency.conf > "$CONF"
fi

nginx -c "$CONF" -t
echo "▸ nginx (panel en :$ADMIN_PORT, hosts HTTP/HTTPS)"
nginx -c "$CONF" -g 'daemon off;' &
NGINX_PID=$!

wait "$CORE_PID"
echo "▸ el core terminó; parando nginx"
cleanup
