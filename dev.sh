#!/usr/bin/env bash
# ─── Guaita — development environment ──────────────────────────────────────────
# nginx + core + panel dev server in containers; only the panel is published on
# the host. Single entry point: ./dev.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PIDFILE="$ROOT/.dev.pid"
GUAITA_DEV_PANEL_PORT="${GUAITA_DEV_PANEL_PORT:-3091}"
HOSTS_PORT="${HOSTS_PORT:-8091}"
HTTPS_PORT="${HTTPS_PORT:-8443}"
export GUAITA_DEV_PANEL_PORT HOSTS_PORT HTTPS_PORT
COMPOSE=(docker compose -f "$ROOT/docker-compose.dev.yml")

CYAN=$'\033[0;36m'; GREEN=$'\033[0;32m'; YELLOW=$'\033[1;33m'; RED=$'\033[0;31m'
DIM=$'\033[2m'; BOLD=$'\033[1m'; NC=$'\033[0m'
say()  { printf '%s▸%s %s\n' "$CYAN" "$NC" "$*"; }
ok()   { printf '%s✓%s %s\n' "$GREEN" "$NC" "$*"; }
warn() { printf '%s!%s %s\n' "$YELLOW" "$NC" "$*"; }
die()  { printf '%s✗%s %s\n' "$RED" "$NC" "$*" >&2; exit 1; }

usage() {
  cat <<EOF
${BOLD}guaita — development environment${NC}

  ./dev.sh              starts guaita, panel and the web origin on :${GUAITA_DEV_PANEL_PORT}
  ./dev.sh restart      stops the running session (if any) and starts it again
  ./dev.sh down         stops and removes the containers (keeps data/)
  ./dev.sh stop         stops the containers without removing them
  ./dev.sh logs [svc]   follows the container logs (default: guaita panel web)
  ./dev.sh shell        shell inside the guaita container (nginx + cargo)
  ./dev.sh net          host interfaces and access URLs
  ./dev.sh status       container state and core health
  ./dev.sh reset        removes the containers, volumes and data/dev

Running ./dev.sh with a session already up (or a stale one) stops it first and
starts a fresh one, so the panel is never left half-up.

Published port: ${GUAITA_DEV_PANEL_PORT} (panel through nginx) · internal: hosts ${HOSTS_PORT}, HTTPS ${HTTPS_PORT}, API 3080, HMR 3000.
Origin for tests inside the compose network: http://web:8080
EOF
}

lan_ips() {
  if command -v ip >/dev/null 2>&1; then
    ip -4 -o addr show scope global 2>/dev/null \
      | awk '{ split($4, a, "/"); if ($2 !~ /^(docker|br-|veth|virbr|tailscale|tun|wg|zt)/) print $2" "a[1] }'
  else
    hostname -I 2>/dev/null | tr ' ' '\n' | awk 'NF {print "host " $1}'
  fi
}

cmd_net() {
  printf '%sHost IPv4 interfaces%s\n' "$BOLD" "$NC"
  if command -v ip >/dev/null 2>&1; then
    ip -4 -o addr show scope global 2>/dev/null | awk '{printf "  %-14s %s\n", $2, $4}'
  else
    hostname -I 2>/dev/null | tr ' ' '\n' | awk 'NF {printf "  %s\n", $1}'
  fi
  printf '\n%sPanel from the LAN%s\n' "$BOLD" "$NC"
  local found=0 iface ip
  while read -r iface ip; do
    [ -n "${ip:-}" ] || continue
    printf '  http://%s:%s/admin/  %s(%s)%s\n' "$ip" "$GUAITA_DEV_PANEL_PORT" "$DIM" "$iface" "$NC"
    found=1
  done < <(lan_ips)
  [ "$found" -eq 1 ] || warn "no usable LAN IPv4"
  printf '  http://127.0.0.1:%s/admin/  %s(local)%s\n' "$GUAITA_DEV_PANEL_PORT" "$DIM" "$NC"
  printf '  Origin for hosts inside compose: %shttp://web:8080%s\n' "$BOLD" "$NC"
}

preflight() {
  docker info >/dev/null 2>&1 || die "no accessible Docker daemon"
  mkdir -p "$ROOT/data/dev"
  if [ ! -f "$ROOT/data/dev/hosts.json" ]; then
    cp "$ROOT/docker/dev/hosts.dev.json" "$ROOT/data/dev/hosts.json"
  fi
}

wait_health() {
  local tries="${1:-120}" i=0
  printf '%s▸%s waiting for the core' "$CYAN" "$NC"
  while [ "$i" -lt "$tries" ]; do
    if "${COMPOSE[@]}" exec -T guaita curl -fsS "http://127.0.0.1:3080/api/health" >/dev/null 2>&1; then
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

# PID of a live ./dev.sh session, or nothing. The command line is checked so a
# recycled PID never gets killed by mistake.
session_pid() {
  local pid
  pid="$(cat "$PIDFILE" 2>/dev/null || true)"
  [ -n "$pid" ] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  ps -p "$pid" -o args= 2>/dev/null | grep -q 'dev\.sh' || return 1
  printf '%s\n' "$pid"
}

# Stops the session that is already running so `./dev.sh` can start a fresh one.
stop_session() {
  local pid="$1" i
  say "stopping the running session (PID $pid)"
  kill -TERM "$pid" 2>/dev/null || true
  for i in $(seq 1 40); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.25
  done
  if kill -0 "$pid" 2>/dev/null; then
    warn "PID $pid did not stop on its own; killing it"
    kill -KILL "$pid" 2>/dev/null || true
  fi
  "${COMPOSE[@]}" stop >/dev/null 2>&1 || true
  rm -f "$PIDFILE"
  ok "previous session stopped"
}

cleanup() {
  local code=$?
  trap - EXIT INT TERM
  printf '\n%s▸%s stopping…\n' "$YELLOW" "$NC"
  rm -f "$PIDFILE"
  "${COMPOSE[@]}" stop >/dev/null 2>&1 || true
  printf '%s✓%s stopped. data/ is kept; "%s./dev.sh reset%s" wipes everything.\n' "$GREEN" "$NC" "$DIM" "$NC"
  exit "$code"
}

start() {
  preflight
  local running
  if running="$(session_pid)"; then
    # Already running: restart it instead of refusing, so a stale session never
    # leaves the panel unreachable.
    stop_session "$running"
  else
    if [ -f "$PIDFILE" ]; then
      warn "removing a stale session file"
      rm -f "$PIDFILE"
    fi
    "${COMPOSE[@]}" stop >/dev/null 2>&1 || true
  fi
  echo $$ > "$PIDFILE"
  trap cleanup EXIT INT TERM

  say "starting guaita + panel + web (the first run compiles the core and installs the panel)"
  "${COMPOSE[@]}" up -d --build

  if ! wait_health 240; then
    "${COMPOSE[@]}" logs --tail 80 guaita panel || true
    die "the core did not respond in time"
  fi

  ok "core up"
  echo
  cmd_net
  echo
  say "session ready (PID $$): panel on :${GUAITA_DEV_PANEL_PORT}"
  say "Ctrl-C stops everything and keeps data/"
  echo
  "${COMPOSE[@]}" logs -f --tail 20 guaita panel web
}

case "${1:-up}" in
  up|start|restart) start ;;
  down)
    if running="$(session_pid)"; then stop_session "$running"; fi
    "${COMPOSE[@]}" down --remove-orphans; rm -f "$PIDFILE"; ok "down"
    ;;
  stop)
    if running="$(session_pid)"; then stop_session "$running"; fi
    "${COMPOSE[@]}" stop >/dev/null 2>&1 || true
    rm -f "$PIDFILE"; ok "stopped"
    ;;
  logs)
    shift
    if [ "$#" -eq 0 ]; then set -- guaita panel web; fi
    "${COMPOSE[@]}" logs -f --tail 100 "$@"
    ;;
  shell)    "${COMPOSE[@]}" exec guaita bash ;;
  net)      cmd_net ;;
  status)
    "${COMPOSE[@]}" ps
    echo
    if "${COMPOSE[@]}" exec -T guaita curl -fsS "http://127.0.0.1:3080/api/health"; then
      echo
    else
      warn "core not responding"
    fi
    ;;
  reset)
    warn "removing containers, volumes and data/dev"
    "${COMPOSE[@]}" down -v --remove-orphans
    rm -rf "$ROOT/data/dev" "$ROOT/panel/.nuxt" "$ROOT/.dev.pid"
    ok "clean"
    ;;
  help|-h|--help) usage ;;
  *) usage; exit 1 ;;
esac
