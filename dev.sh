#!/usr/bin/env bash
# ─── Guaita — entorno de desarrollo ──────────────────────────────────────────
# nginx + core dentro de un contenedor (el core se recompila al guardar) y el
# panel Nuxt en el host con HMR. Punto de entrada único: ./dev.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PIDFILE="$ROOT/.dev.pid"
PANEL_PORT="${PANEL_PORT:-3000}"
ADMIN_PORT="${ADMIN_PORT:-8090}"
HOSTS_PORT="${HOSTS_PORT:-8091}"
API_PORT="${API_PORT:-3080}"
export ADMIN_PORT HOSTS_PORT API_PORT PANEL_PORT
COMPOSE=(docker compose -f "$ROOT/docker-compose.dev.yml")

CYAN=$'\033[0;36m'; GREEN=$'\033[0;32m'; YELLOW=$'\033[1;33m'; RED=$'\033[0;31m'
DIM=$'\033[2m'; BOLD=$'\033[1m'; NC=$'\033[0m'
say()  { printf '%s▸%s %s\n' "$CYAN" "$NC" "$*"; }
ok()   { printf '%s✓%s %s\n' "$GREEN" "$NC" "$*"; }
warn() { printf '%s!%s %s\n' "$YELLOW" "$NC" "$*"; }
die()  { printf '%s✗%s %s\n' "$RED" "$NC" "$*" >&2; exit 1; }

usage() {
  cat <<EOF
${BOLD}guaita — entorno de desarrollo${NC}

  ./dev.sh              levanta nginx + core y el panel en :${ADMIN_PORT}
  ./dev.sh down         para y elimina el contenedor (conserva data/)
  ./dev.sh stop         para el contenedor sin eliminarlo
  ./dev.sh logs [svc]   sigue los logs del contenedor
  ./dev.sh shell        shell dentro del contenedor (nginx + cargo)
  ./dev.sh net          interfaces del host y URLs de acceso
  ./dev.sh status       estado del contenedor y salud del core
  ./dev.sh reset        borra contenedor, volúmenes de cargo y data/dev

Puertos: ${ADMIN_PORT} panel por nginx (entrada) · ${HOSTS_PORT} vhosts gestionados · ${API_PORT} API · ${PANEL_PORT} HMR interno
EOF
}

lan_ips() {
  ip -4 -o addr show scope global 2>/dev/null \
    | awk '{ split($4, a, "/"); if ($2 !~ /^(docker|br-|veth|virbr|tailscale|tun|wg|zt)/) print $2" "a[1] }'
}

cmd_net() {
  printf '%sInterfaces IPv4 del host%s\n' "$BOLD" "$NC"
  ip -4 -o addr show scope global 2>/dev/null | awk '{printf "  %-14s %s\n", $2, $4}'
  printf '\n%sPanel desde la LAN%s\n' "$BOLD" "$NC"
  local found=0 iface ip
  while read -r iface ip; do
    [ -n "${ip:-}" ] || continue
    printf '  http://%s:%s/admin/  %s(%s)%s\n' "$ip" "$ADMIN_PORT" "$DIM" "$iface" "$NC"
    found=1
  done < <(lan_ips)
  [ "$found" -eq 1 ] || warn "sin IPv4 de LAN utilizable"
  printf '  http://127.0.0.1:%s/admin/  %s(local)%s\n' "$ADMIN_PORT" "$DIM" "$NC"
  printf '  http://127.0.0.1:%s/  %s(hosts gestionados, por Host: %s)%s\n' "$HOSTS_PORT" "$DIM" "dev.guaita.local" "$NC"
}

preflight() {
  docker info >/dev/null 2>&1 || die "no hay daemon de Docker accesible"
  command -v node >/dev/null 2>&1 || die "falta Node 20+"
  command -v lsof >/dev/null 2>&1 || die "falta lsof (se usa para liberar el puerto del panel)"
  local major
  major="$(node --version | sed 's/v\([0-9]*\).*/\1/')"
  [ "$major" -ge 20 ] || die "Node 20+ requerido (hay $(node --version))"
  mkdir -p "$ROOT/data/dev"
  if [ ! -f "$ROOT/data/dev/hosts.json" ]; then
    cp "$ROOT/docker/dev/hosts.dev.json" "$ROOT/data/dev/hosts.json"
  fi
  if [ ! -d "$ROOT/panel/node_modules" ]; then
    say "instalando dependencias del panel"
    ( cd "$ROOT/panel" && npm install )
  fi
}

wait_health() {
  local tries="${1:-120}" i=0
  printf '%s▸%s esperando al core' "$CYAN" "$NC"
  while [ "$i" -lt "$tries" ]; do
    if curl -fsS "http://127.0.0.1:${API_PORT}/api/health" >/dev/null 2>&1; then
      printf ' %sok%s\n' "$GREEN" "$NC"
      return 0
    fi
    printf '.'
    sleep 2
    i=$((i + 1))
  done
  printf ' %stimeout%s\n' "$RED" "$NC"
  return 1
}

# npm lanza `sh -c nuxt dev` y este `node`: matar solo npm deja el servidor huérfano.
stop_panel() {
  local pids
  if [ -n "${PANEL_PID:-}" ] && kill -0 "$PANEL_PID" 2>/dev/null; then
    pkill -TERM -P "$PANEL_PID" 2>/dev/null || true
    kill -TERM "$PANEL_PID" 2>/dev/null || true
  fi
  sleep 1
  pids="$(lsof -ti ":${PANEL_PORT}" 2>/dev/null || true)"
  if [ -n "$pids" ]; then
    kill -TERM $pids 2>/dev/null || true
    sleep 1
    pids="$(lsof -ti ":${PANEL_PORT}" 2>/dev/null || true)"
    [ -n "$pids" ] && kill -KILL $pids 2>/dev/null || true
  fi
}

cleanup() {
  local code=$?
  trap - EXIT INT TERM
  printf '\n%s▸%s parando…\n' "$YELLOW" "$NC"
  stop_panel
  rm -f "$PIDFILE"
  printf '%s▸%s parando contenedor…\n' "$YELLOW" "$NC"
  "${COMPOSE[@]}" stop >/dev/null 2>&1 || true
  printf '%s✓%s parado. data/ se conserva; "%s./dev.sh reset%s" limpia del todo.\n' "$GREEN" "$NC" "$DIM" "$NC"
  exit "$code"
}

start() {
  preflight
  if [ -f "$PIDFILE" ]; then
    local old
    old="$(cat "$PIDFILE" 2>/dev/null || true)"
    if [ -n "$old" ] && kill -0 "$old" 2>/dev/null; then
      die "ya hay una sesión de desarrollo viva (PID $old); rm -f $PIDFILE para forzar"
    fi
    rm -f "$PIDFILE"
  fi
  echo $$ > "$PIDFILE"
  trap cleanup EXIT INT TERM

  say "levantando nginx + core (la primera vez compila el core dentro del contenedor)"
  "${COMPOSE[@]}" up -d --build

  if ! wait_health 180; then
    "${COMPOSE[@]}" logs --tail 60 guaita || true
    die "el core no respondió en el tiempo esperado"
  fi

  ok "core arriba"
  echo
  cmd_net
  echo
  say "panel en http://127.0.0.1:${ADMIN_PORT}/admin/  (HMR en :${PANEL_PORT}, solo local · Ctrl-C para parar todo)"
  echo
  # El punto de entrada es nginx (:8090); el servidor de HMR solo escucha en local.
  ( cd "$ROOT/panel" && exec env NUXT_TELEMETRY_DISABLED=1 npm run dev -- --host 127.0.0.1 --port "$PANEL_PORT" ) &
  PANEL_PID=$!
  wait "$PANEL_PID"
}

case "${1:-up}" in
  up|start) start ;;
  down)     "${COMPOSE[@]}" down --remove-orphans; rm -f "$PIDFILE"; ok "abajo" ;;
  stop)     "${COMPOSE[@]}" stop; rm -f "$PIDFILE"; ok "parado" ;;
  logs)     shift; "${COMPOSE[@]}" logs -f --tail 100 "${@:-guaita}" ;;
  shell)    "${COMPOSE[@]}" exec guaita bash ;;
  net)      cmd_net ;;
  status)
    "${COMPOSE[@]}" ps
    echo
    if curl -fsS "http://127.0.0.1:${API_PORT}/api/health"; then echo; else warn "core sin respuesta"; fi
    ;;
  reset)
    warn "borrando contenedor, volúmenes de cargo y data/dev"
    "${COMPOSE[@]}" down -v --remove-orphans
    rm -rf "$ROOT/data/dev" "$ROOT/panel/.nuxt" "$ROOT/.dev.pid"
    ok "limpio"
    ;;
  help|-h|--help) usage ;;
  *) usage; exit 1 ;;
esac
