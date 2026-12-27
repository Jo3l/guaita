#!/usr/bin/env bash
# ─── Guaita — development environment ──────────────────────────────────────────
# nginx + core inside a container (the core is recompiled on save) and the
# Nuxt panel on the host with HMR. Single entry point: ./dev.sh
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
${BOLD}guaita — development environment${NC}

  ./dev.sh              starts nginx + core and the panel on :${ADMIN_PORT}
  ./dev.sh restart      stops the running session (if any) and starts it again
  ./dev.sh down         stops and removes the container (keeps data/)
  ./dev.sh stop         stops the container without removing it
  ./dev.sh logs [svc]   follows the container logs
  ./dev.sh shell        shell inside the container (nginx + cargo)
  ./dev.sh net          host interfaces and access URLs
  ./dev.sh status       container state and core health
  ./dev.sh reset        removes the container, cargo volumes and data/dev

Running ./dev.sh with a session already up (or a stale one) stops it first and
starts a fresh one, so the panel is never left half-up.

Ports: ${ADMIN_PORT} panel through nginx (entry) · ${HOSTS_PORT} managed vhosts · ${API_PORT} API · ${PANEL_PORT} internal HMR
EOF
}

lan_ips() {
  ip -4 -o addr show scope global 2>/dev/null \
    | awk '{ split($4, a, "/"); if ($2 !~ /^(docker|br-|veth|virbr|tailscale|tun|wg|zt)/) print $2" "a[1] }'
}

cmd_net() {
  printf '%sHost IPv4 interfaces%s\n' "$BOLD" "$NC"
  ip -4 -o addr show scope global 2>/dev/null | awk '{printf "  %-14s %s\n", $2, $4}'
  printf '\n%sPanel from the LAN%s\n' "$BOLD" "$NC"
  local found=0 iface ip
  while read -r iface ip; do
    [ -n "${ip:-}" ] || continue
    printf '  http://%s:%s/admin/  %s(%s)%s\n' "$ip" "$ADMIN_PORT" "$DIM" "$iface" "$NC"
    found=1
  done < <(lan_ips)
  [ "$found" -eq 1 ] || warn "no usable LAN IPv4"
  printf '  http://127.0.0.1:%s/admin/  %s(local)%s\n' "$ADMIN_PORT" "$DIM" "$NC"
  printf '  http://127.0.0.1:%s/  %s(managed hosts, by Host: %s)%s\n' "$HOSTS_PORT" "$DIM" "dev.guaita.local" "$NC"
}

# Nuxt watches the panel and its build output with chokidar. When another project has filled the
# kernel's inotify budget (a Vite server watching node_modules can take >100k watches), nuxi dies
# with dozens of ENOSPC stack traces and dev.sh tears the container down. Fail once, up front,
# with the exact command that fixes it.
check_inotify() {
  node -e '
const fs = require("fs");
const max = Number(fs.readFileSync("/proc/sys/fs/inotify/max_user_watches", "utf8"));
const counts = [];
for (const pid of fs.readdirSync("/proc").filter((p) => /^\d+$/.test(p))) {
  let watches = 0;
  try {
    for (const fd of fs.readdirSync(`/proc/${pid}/fdinfo`)) {
      try {
        const text = fs.readFileSync(`/proc/${pid}/fdinfo/${fd}`, "utf8");
        watches += (text.match(/^inotify wd:/gm) || []).length;
      } catch {}
    }
  } catch { continue; }
  if (!watches) continue;
  let cmd = "";
  try { cmd = fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").replace(/\0/g, " ").trim().slice(0, 90); } catch {}
  counts.push({ pid, watches, cmd });
}
counts.sort((a, b) => b.watches - a.watches);
const used = counts.reduce((sum, entry) => sum + entry.watches, 0);
const free = max - used;
if (free >= 4000) process.exit(0);
const top = counts.slice(0, 3).map((c) => `  PID ${c.pid} (${c.watches} watches): ${c.cmd}`).join("\n");
console.error(`only ${free} inotify watches free (${used} of ${max} in use):\n${top}`);
console.error("  raise the limit:  sudo sysctl -w fs.inotify.max_user_watches=524288");
console.error("  and persist it:   echo \x27fs.inotify.max_user_watches=524288\x27 | sudo tee /etc/sysctl.d/99-inotify.conf");
console.error("  or stop the dev server above.");
process.exit(1);
' 2>&1 || die "not enough inotify watches for the panel watcher (see above)"
}

preflight() {
  docker info >/dev/null 2>&1 || die "no accessible Docker daemon"
  command -v node >/dev/null 2>&1 || die "missing Node 20+"
  command -v lsof >/dev/null 2>&1 || die "missing lsof (used to free the panel port)"
  local major
  major="$(node --version | sed 's/v\([0-9]*\).*/\1/')"
  [ "$major" -ge 20 ] || die "Node 20+ required (found $(node --version))"
  check_inotify
  mkdir -p "$ROOT/data/dev"
  if [ ! -f "$ROOT/data/dev/hosts.json" ]; then
    cp "$ROOT/docker/dev/hosts.dev.json" "$ROOT/data/dev/hosts.json"
  fi
  if [ ! -d "$ROOT/panel/node_modules" ]; then
    say "installing panel dependencies"
    ( cd "$ROOT/panel" && npm install )
  fi
}

wait_health() {
  local tries="${1:-120}" i=0
  printf '%s▸%s waiting for the core' "$CYAN" "$NC"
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

# npm spawns `sh -c nuxt dev` and this `node`: killing only npm leaves the server orphaned.
stop_panel() {
  local pids
  if [ -n "${PANEL_PID:-}" ] && kill -0 "$PANEL_PID" 2>/dev/null; then
    pkill -TERM -P "$PANEL_PID" 2>/dev/null || true
    kill -TERM "$PANEL_PID" 2>/dev/null || true
  fi
  sleep 1
  pids="$(lsof -ti -a -i ":${PANEL_PORT}" -sTCP:LISTEN 2>/dev/null || true)"
  if [ -n "$pids" ]; then
    kill -TERM $pids 2>/dev/null || true
    sleep 1
    pids="$(lsof -ti -a -i ":${PANEL_PORT}" -sTCP:LISTEN 2>/dev/null || true)"
    [ -n "$pids" ] && kill -KILL $pids 2>/dev/null || true
  fi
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

# Stops the session that is already running so `./dev.sh` can start a fresh one:
# the old script's trap stops its panel and the container, and anything orphaned
# (panel on the HMR port, container still up) is cleaned here as well.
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
  stop_panel
  "${COMPOSE[@]}" stop >/dev/null 2>&1 || true
  rm -f "$PIDFILE"
  ok "previous session stopped"
}

cleanup() {
  local code=$?
  trap - EXIT INT TERM
  printf '\n%s▸%s stopping…\n' "$YELLOW" "$NC"
  stop_panel
  rm -f "$PIDFILE"
  printf '%s▸%s stopping container…\n' "$YELLOW" "$NC"
  "${COMPOSE[@]}" stop >/dev/null 2>&1 || true
  printf '%s✓%s stopped. data/ is kept; "%s./dev.sh reset%s" wipes everything.\n' "$GREEN" "$NC" "$DIM" "$NC"
  exit "$code"
}

start() {
  preflight
  local running
  if running="$(session_pid)"; then
    # Already running: restart it instead of refusing, so a stale session (panel dead
    # while the container still answers) never leaves the panel unreachable.
    stop_session "$running"
  else
    if [ -f "$PIDFILE" ]; then
      warn "removing a stale session file"
      rm -f "$PIDFILE"
    fi
    if lsof -ti -a -i ":${PANEL_PORT}" -sTCP:LISTEN >/dev/null 2>&1; then
      warn "freeing :${PANEL_PORT} (panel left over from an earlier run)"
      stop_panel
    fi
    "${COMPOSE[@]}" stop >/dev/null 2>&1 || true
  fi
  echo $$ > "$PIDFILE"
  trap cleanup EXIT INT TERM

  say "starting nginx + core (the first run compiles the core inside the container)"
  "${COMPOSE[@]}" up -d --build

  if ! wait_health 180; then
    "${COMPOSE[@]}" logs --tail 60 guaita || true
    die "the core did not respond in time"
  fi

  ok "core up"
  echo
  cmd_net
  echo
  say "session ready (PID $$): panel on :${ADMIN_PORT} · HMR on :${PANEL_PORT} · API on :${API_PORT}"
  say "Ctrl-C stops everything and keeps data/"
  echo
  # The entry point is nginx (:8090); the HMR server only listens locally.
  ( cd "$ROOT/panel" && exec env NUXT_TELEMETRY_DISABLED=1 npm run dev -- --host 127.0.0.1 --port "$PANEL_PORT" ) &
  PANEL_PID=$!
  wait "$PANEL_PID"
}

case "${1:-up}" in
  up|start|restart) start ;;
  down)
    if running="$(session_pid)"; then stop_session "$running"; else stop_panel; fi
    "${COMPOSE[@]}" down --remove-orphans; rm -f "$PIDFILE"; ok "down"
    ;;
  stop)
    if running="$(session_pid)"; then stop_session "$running"; else stop_panel; fi
    "${COMPOSE[@]}" stop >/dev/null 2>&1 || true
    rm -f "$PIDFILE"; ok "stopped"
    ;;
  logs)     shift; "${COMPOSE[@]}" logs -f --tail 100 "${@:-guaita}" ;;
  shell)    "${COMPOSE[@]}" exec guaita bash ;;
  net)      cmd_net ;;
  status)
    "${COMPOSE[@]}" ps
    echo
    if curl -fsS "http://127.0.0.1:${API_PORT}/api/health"; then echo; else warn "core not responding"; fi
    ;;
  reset)
    warn "removing container, cargo volumes and data/dev"
    "${COMPOSE[@]}" down -v --remove-orphans
    rm -rf "$ROOT/data/dev" "$ROOT/panel/.nuxt" "$ROOT/.dev.pid"
    ok "clean"
    ;;
  help|-h|--help) usage ;;
  *) usage; exit 1 ;;
esac
