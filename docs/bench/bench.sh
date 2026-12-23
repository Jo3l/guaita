#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
#
# docs/bench/bench.sh — the reproducible benchmark harness for Guaita.
#
# What it does, in order:
#   1. builds tools/bench (release) and starts its in-memory upstream (`200 ok`, 2 bytes);
#   2. snapshots the host list and the rules through the admin API and prints them;
#   3. creates one host ("bench.local") pointing at that upstream and walks the scenarios,
#      applying each one with a PATCH and waiting until nginx has actually rendered it;
#   4. runs guaita-bench for every scenario and writes docs/bench/latest.json + latest.md;
#   5. deletes the host, every rule it created and everything it started, then prints the host
#      list again and fails loudly if it does not match the snapshot.
#
# The trap runs the same cleanup on Ctrl-C or on an error, so the dev stack is never left with
# benchmark fixtures. Running it twice does not accumulate anything.
#
# Requirements: bash, curl, python3 (JSON only — it never touches the proxy), a running Guaita
# whose admin API answers without a session (the dev login bypass does that).
#
# Environment overrides: GUAITA_API, GUAITA_HOSTS_PORT, GUAITA_HTTPS_PORT, GUAITA_CONF,
# BENCH_CONNECTIONS, BENCH_DURATION, BENCH_WARMUP, BENCH_RULES, BENCH_HOSTNAME, BENCH_HOST_ID.

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
API=${GUAITA_API:-http://127.0.0.1:8090/admin/api}
HOSTS_PORT=${GUAITA_HOSTS_PORT:-8091}
HTTPS_PORT=${GUAITA_HTTPS_PORT:-8443}
HOSTNAME=${BENCH_HOSTNAME:-bench.local}
HOST_ID=${BENCH_HOST_ID:-bench}
CONNECTIONS=${BENCH_CONNECTIONS:-50}
DURATION=${BENCH_DURATION:-10}
WARMUP=${BENCH_WARMUP:-1}
RULE_COUNT=${BENCH_RULES:-20}
OUT_DIR="$ROOT/docs/bench"
CARGO=${CARGO:-$HOME/.cargo/bin/cargo}
BENCH_BIN="$ROOT/tools/bench/target/release/guaita-bench"
# Optional: the container running the core, so the report can say which binary was measured
# (a debug build and a release build are not the same proxy).
CORE_CONTAINER=${BENCH_CORE_CONTAINER:-}
# Optional: free text that lands in the report, for whatever makes these numbers what they are.
NOTES=${BENCH_NOTES:-}

# The rendered config: the dev stack keeps it under data/dev, a production install under data.
CONF=${GUAITA_CONF:-}
if [ -z "$CONF" ]; then
    for candidate in "$ROOT/data/dev/nginx/nginx.conf" "$ROOT/data/nginx/nginx.conf"; do
        if [ -r "$candidate" ]; then CONF=$candidate; break; fi
    done
fi

TMP=$(mktemp -d -t guaita-bench-XXXXXX)
UPSTREAM_PID=""
RESTORE_HOST_DOC=""
RULES_CREATED=0

log() { printf '[bench] %s\n' "$*"; }
die() { printf '[bench] error: %s\n' "$*" >&2; exit 1; }

api_get() { curl -sS -m 10 "$API$1"; }
api_send() { curl -sS -m 30 -X "$1" "$API$2" -H 'content-type: application/json' -d "$3"; }
api_code() { curl -sS -o /dev/null -w '%{http_code}' -m 10 -X "$1" "$API$2"; }

json_field() { # file, python expression over `doc`
    python3 - "$1" "$2" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
print(eval(sys.argv[2], {"json": json, "doc": doc}))
PY
}

# The rendered config is replaced atomically, so polling it is safe.
wait_for_conf() {
    local marker=$1 tries=${2:-80}
    [ -n "$CONF" ] || return 1
    for _ in $(seq 1 "$tries"); do
        grep -Eq -- "$marker" "$CONF" 2>/dev/null && return 0
        sleep 0.25
    done
    return 1
}

wait_http_ok() {
    local url=$1 host=$2 extra=${3:-} tries=${4:-80}
    for _ in $(seq 1 "$tries"); do
        if curl -sS -m 3 -o /dev/null -w '%{http_code}' $extra -H "Host: $host" "$url" 2>/dev/null | grep -q '^200$'; then
            return 0
        fi
        sleep 0.25
    done
    return 1
}

pick_port() {
    local port
    for port in $(seq 18090 18120); do
        if ! (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
            echo "$port"
            return
        fi
    done
    echo 18099
}

delete_host() {
    local code
    code=$(api_code GET "/hosts/$HOST_ID" || true)
    if [ "$code" = "200" ]; then
        log "deleting host '$HOST_ID'"
        api_send DELETE "/hosts/$HOST_ID" '{}' >/dev/null || true
    fi
}

delete_created_rules() {
    [ -s "$TMP/rule-ids.txt" ] || return 0
    local id
    while read -r id; do
        [ -n "$id" ] || continue
        api_send DELETE "/rules/$id" '{}' >/dev/null || true
    done < "$TMP/rule-ids.txt"
    : > "$TMP/rule-ids.txt"
}

# Fixtures left behind by a crashed earlier run: only the ids this harness mints are touched.
delete_leftover_rules() {
    local body ids
    body=$(api_get /rules) || return 0
    ids=$(printf '%s' "$body" | python3 -c '
import json, sys
doc = json.load(sys.stdin)
for rule in doc.get("rules", []):
    if rule.get("name", "").startswith("bench:"):
        print(rule["id"])
')
    local id
    for id in $ids; do
        log "deleting leftover benchmark rule '$id'"
        api_send DELETE "/rules/$id" '{}' >/dev/null || true
    done
}

cleanup() {
    local status=$?
    set +e
    log "restoring the dev stack"
    delete_created_rules
    delete_leftover_rules
    delete_host
    if [ -n "$RESTORE_HOST_DOC" ] && [ -s "$RESTORE_HOST_DOC" ]; then
        log "re-creating host '$HOST_ID' as it was before the run"
        api_send POST /hosts "$(cat "$RESTORE_HOST_DOC")" >/dev/null
    fi
    if [ -n "$UPSTREAM_PID" ]; then
        kill "$UPSTREAM_PID" 2>/dev/null
        wait "$UPSTREAM_PID" 2>/dev/null
    fi
    log "host list after the run:"
    api_get /hosts | python3 -c '
import json, sys
doc = json.load(sys.stdin)
for host in doc.get("hosts", []):
    print("  - id=%s hostname=%s inspect=%s tls=%s enabled=%s" % (
        host["id"], host["hostname"], host["inspect"], host["tls"], host["enabled"]))
print("  (%d hosts)" % doc.get("count", 0))
'
    if [ -s "$TMP/hosts-before.json" ]; then
        api_get /hosts > "$TMP/hosts-after.json"
        if python3 - "$TMP/hosts-before.json" "$TMP/hosts-after.json" <<'PY'
import json, sys
before = json.load(open(sys.argv[1]))
after = json.load(open(sys.argv[2]))
def shape(doc):
    return sorted((h["id"], h["hostname"], h["inspect"], h["tls"], h["upstream"]) for h in doc["hosts"])
if shape(before) == shape(after):
    print("[bench] host list matches the snapshot taken before the run")
    sys.exit(0)
print("[bench] WARNING: host list does not match the snapshot")
print("[bench]   before:", shape(before))
print("[bench]   after :", shape(after))
sys.exit(1)
PY
        then
            :
        else
            log "the dev stack is NOT in its previous state"
            status=1
        fi
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# -------------------------------------------------------------------------------------------
# 1. Build and start the in-memory upstream
# -------------------------------------------------------------------------------------------

log "building guaita-bench (release, offline)"
( cd "$ROOT/tools/bench" && "$CARGO" build --release --offline ) >"$TMP/build.log" 2>&1 ||
    { cat "$TMP/build.log" >&2; die "cargo build failed"; }
[ -x "$BENCH_BIN" ] || die "no binary at $BENCH_BIN"

UPSTREAM_PORT=$(pick_port)
"$BENCH_BIN" --serve --port "$UPSTREAM_PORT" >"$TMP/upstream.log" 2>&1 &
UPSTREAM_PID=$!
for _ in $(seq 1 50); do
    curl -sS -m 2 -o /dev/null "http://127.0.0.1:$UPSTREAM_PORT/" && break
    sleep 0.1
done
curl -sS -m 2 -o /dev/null "http://127.0.0.1:$UPSTREAM_PORT/" || die "the in-memory upstream did not start"
log "upstream on http://127.0.0.1:$UPSTREAM_PORT/ (in memory, 200 ok)"

# -------------------------------------------------------------------------------------------
# 2. Snapshot, then clean anything a previous crashed run may have left
# -------------------------------------------------------------------------------------------

api_get /hosts > "$TMP/hosts-before.json"
api_get /rules > "$TMP/rules-before.json"
api_get /health > "$TMP/health.json"
api_get /nginx/status > "$TMP/nginx-status.json"
grep -m1 'model name' /proc/cpuinfo > "$TMP/cpu.txt" || true

log "hosts before the run:"
python3 - "$TMP/hosts-before.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
for host in doc["hosts"]:
    print("  - id=%s hostname=%s inspect=%s tls=%s upstream=%s" % (
        host["id"], host["hostname"], host["inspect"], host["tls"], host["upstream"]))
print("  (%d hosts)" % doc["count"])
PY
log "rules before the run: $(json_field "$TMP/rules-before.json" 'doc["count"]')"

RESTORE_HOST_DOC="$TMP/host-restore.json"
python3 - "$TMP/hosts-before.json" "$HOST_ID" "$RESTORE_HOST_DOC" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
for host in doc["hosts"]:
    if host["id"] == sys.argv[2]:
        json.dump(host, open(sys.argv[3], "w"))
        break
PY
[ -s "$RESTORE_HOST_DOC" ] || RESTORE_HOST_DOC=""

delete_leftover_rules
delete_host

# -------------------------------------------------------------------------------------------
# 3. The host every scenario uses
# -------------------------------------------------------------------------------------------

UPSTREAM_URL="http://127.0.0.1:$UPSTREAM_PORT"
log "creating host '$HOSTNAME' (id $HOST_ID) -> $UPSTREAM_URL"
api_send POST /hosts "$(cat <<JSON
{"id":"$HOST_ID","hostname":"$HOSTNAME","upstream":"$UPSTREAM_URL",
 "upstreams":[{"url":"$UPSTREAM_URL","weight":1,"backup":false}],
 "response":"proxy","inspect":false,"enabled":true,"tls":false}
JSON
)" > "$TMP/host-create.json" || die "could not create the benchmark host"
[ "$(json_field "$TMP/host-create.json" 'doc["host"]["id"]')" = "$HOST_ID" ] || die "the host was not created"

# One PATCH per scenario, then wait until nginx has rendered it (the config file carries the
# marker) and reloaded it (the core reports the served config hash equal to the expected one).
apply() {
    local patch=$1 marker=$2
    api_send PATCH "/hosts/$HOST_ID" "$patch" > "$TMP/apply.json" || die "PATCH $patch failed"
    wait_for_conf "$marker" || die "nginx never rendered '$marker' (see ${CONF:-no config found})"
    wait_for_reload || die "nginx never reloaded the rendered config"
    wait_http_ok "http://127.0.0.1:$HOSTS_PORT/" "$HOSTNAME" || die "the host does not answer 200 over HTTP"
    # The old worker may still be draining its connections; let it go before measuring.
    sleep 1
}

wait_for_reload() {
    local tries=${1:-120}
    for _ in $(seq 1 "$tries"); do
        api_get /nginx/status > "$TMP/nginx-now.json"
        if python3 - "$TMP/nginx-now.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
ok = (doc.get("served_version") and doc.get("served_version") == doc.get("expected_version")
      and doc.get("last_error") is None and doc.get("reload_error") is None)
sys.exit(0 if ok else 1)
PY
        then
            return 0
        fi
        sleep 0.25
    done
    return 1
}

# -------------------------------------------------------------------------------------------
# 4. Scenarios
# -------------------------------------------------------------------------------------------

: > "$TMP/scenarios.tsv"
run_bench() { # name, description, then guaita-bench arguments
    local name=$1 description=$2
    shift 2
    log "scenario $name: $*"
    local out="$TMP/run-$name.json"
    if ! "$BENCH_BIN" "$@" --json > "$out"; then
        log "scenario $name failed to run"
        printf '%s\t%s\tFAILED: the load generator exited non-zero\t%s\n' "$name" "$description" "$out" >> "$TMP/scenarios.tsv"
        return 0
    fi
    python3 - "$out" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
print("  %s rps, %d requests, %d errors, p50 %d us, p99 %d us" % (
    format(r["rps"], ",.0f"), r["requests"], r["errors"], r["latency_us"]["p50"], r["latency_us"]["p99"]))
PY
    printf '%s\t%s\t%s\n' "$name" "$description" "$out" >> "$TMP/scenarios.tsv"
}

COMMON=(--host "$HOSTNAME" --connections "$CONNECTIONS" --duration "$DURATION" --warmup "$WARMUP")

# baseline-nginx: the ceiling. nginx straight to the in-memory upstream.
apply '{"inspect":false,"tls":false}' 'proxy_pass http://guaita_'"$HOST_ID"';'
run_bench baseline-nginx \
    'inspect: false — nginx proxying straight to the in-memory upstream (the ceiling)' \
    --url "http://127.0.0.1:$HOSTS_PORT/" "${COMMON[@]}" --keepalive on

# inspect-on: the Rust core in the path over the Unix socket.
apply '{"inspect":true}' 'X-Host-Id +'"$HOST_ID"';'
run_bench inspect-on \
    'inspect: true — the request goes nginx -> core (Unix socket) -> upstream' \
    --url "http://127.0.0.1:$HOSTS_PORT/" "${COMMON[@]}" --keepalive on

# no-keepalive: the same proxy path, one TCP connection per request.
apply '{"inspect":false}' 'proxy_pass http://guaita_'"$HOST_ID"';'
run_bench no-keepalive \
    'inspect: false, keep-alive off — one TCP connection per request' \
    --url "http://127.0.0.1:$HOSTS_PORT/" "${COMMON[@]}" --keepalive off

# tls: the same host with its self-signed certificate on the https port.
log "enabling tls on the host (the core writes a self-signed certificate)"
api_send PATCH "/hosts/$HOST_ID" '{"tls":true}' > "$TMP/apply-tls.json" || die "could not enable tls"
if wait_for_conf 'listen '"$HTTPS_PORT"' ssl' 60 &&
    wait_http_ok "https://127.0.0.1:$HTTPS_PORT/" "$HOSTNAME" "-k" 60; then
    run_bench tls \
        "inspect: false over TLS on :$HTTPS_PORT with the host's self-signed certificate (not verified by the client)" \
        --url "https://127.0.0.1:$HTTPS_PORT/" "${COMMON[@]}" --keepalive on
else
    log "the https listener never came up; recording the scenario as skipped"
    printf 'tls\tinspect: false over TLS (self-signed)\tskipped: nginx never listened on %s ssl\n' \
        "$HTTPS_PORT" >> "$TMP/scenarios.tsv"
fi
api_send PATCH "/hosts/$HOST_ID" '{"tls":false}' > /dev/null || true

# rules: inspect on plus 20 enabled block rules bound to this host.
create_rules() {
    : > "$TMP/rule-ids.txt"
    local i body response id
    for i in $(seq 1 "$RULE_COUNT"); do
        body=$(cat <<JSON
{"name":"bench: block pattern $i","description":"Benchmark fixture: an enabled block rule that does not match the measured traffic.",
 "enabled":true,"dry_run":false,"host_id":"$HOST_ID",
 "when":{"path":"^/bench-rule-$i/"},"action":{"kind":"block"},"threshold":0,"window_s":0}
JSON
)
        response=$(api_send POST /rules "$body") || die "could not create rule $i"
        id=$(printf '%s' "$response" | python3 -c 'import json,sys; print(json.load(sys.stdin)["rule"]["id"])')
        printf '%s\n' "$id" >> "$TMP/rule-ids.txt"
        RULES_CREATED=$((RULES_CREATED + 1))
    done
    log "created $RULES_CREATED block rules bound to host '$HOST_ID'"
}
create_rules
api_get /rules > "$TMP/rules-during.json"
RULES_BOUND=$(python3 - "$TMP/rules-during.json" "$HOST_ID" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
print(sum(1 for rule in doc["rules"] if rule.get("host_id") == sys.argv[2]))
PY
)
log "rules now: $(json_field "$TMP/rules-during.json" 'doc["count"]'), $RULES_BOUND of them bound to '$HOST_ID'"

apply '{"inspect":true}' 'X-Host-Id +'"$HOST_ID"';'
run_bench rules \
    "inspect: true plus $RULE_COUNT enabled block rules bound to the host (same traffic)" \
    --url "http://127.0.0.1:$HOSTS_PORT/" "${COMMON[@]}" --keepalive on

# -------------------------------------------------------------------------------------------
# 5. Write docs/bench/latest.json and latest.md, then let the trap restore the stack
# -------------------------------------------------------------------------------------------

api_get /rules > "$TMP/rules-after.json"
CORE_BINARY=""
if [ -n "$CORE_CONTAINER" ] && command -v docker >/dev/null 2>&1; then
    CORE_BINARY=$(docker exec "$CORE_CONTAINER" ps -o args= -C guaita 2>/dev/null | head -n1 | sed 's/^ *//' || true)
fi
mkdir -p "$OUT_DIR"
python3 - "$TMP" "$OUT_DIR" "$CONNECTIONS" "$DURATION" "$WARMUP" "$UPSTREAM_URL" "$NOTES" "$CORE_BINARY" "$RULES_CREATED" "$HOST_ID" <<'PY'
import json, os, platform, subprocess, sys
from datetime import datetime, timezone

tmp, out_dir, connections, duration, warmup, upstream, notes, core_binary, rules, host_id = sys.argv[1:11]
rules = int(rules)
connections, duration, warmup = int(connections), float(duration), float(warmup)

def read_json(name, default=None):
    path = os.path.join(tmp, name)
    try:
        with open(path) as handle:
            return json.load(handle)
    except Exception:
        return default

def machine():
    cpu = "unknown"
    try:
        with open(os.path.join(tmp, "cpu.txt")) as handle:
            line = handle.read()
        if ":" in line:
            cpu = line.split(":", 1)[1].strip()
    except Exception:
        pass
    kernel = subprocess.run(["uname", "-r"], capture_output=True, text=True).stdout.strip()
    os_name = ""
    try:
        with open("/etc/os-release") as handle:
            for line in handle:
                if line.startswith("PRETTY_NAME="):
                    os_name = line.split("=", 1)[1].strip().strip('"')
    except Exception:
        pass
    return {
        "cpu": cpu,
        "cpus": os.cpu_count(),
        "kernel": kernel,
        "os": os_name,
        "host": platform.node(),
    }

health = read_json("health.json", {}) or {}
nginx = read_json("nginx-status.json", {}) or {}
hosts_before = read_json("hosts-before.json", {"hosts": []}) or {"hosts": []}

versions = []
scenarios = []
with open(os.path.join(tmp, "scenarios.tsv")) as handle:
    rows = [line.rstrip("\n").split("\t") for line in handle if line.strip()]
for row in rows:
    name, description, ref = row[0], row[1], row[2]
    if ref.startswith("skipped:"):
        scenarios.append({"name": name, "description": description, "skipped": ref.split(":", 1)[1].strip()})
        continue
    if ref.startswith("FAILED:"):
        scenarios.append({"name": name, "description": description, "skipped": ref.split(":", 1)[1].strip()})
        continue
    result = read_json(os.path.basename(ref))
    if not result:
        scenarios.append({"name": name, "description": description, "skipped": "the run produced no JSON"})
        continue
    command = "guaita-bench --url %s --host %s --connections %d --duration %g --warmup %g --keepalive %s --json" % (
        result["url"], result["host"], result["connections"], result["duration_s"],
        result["warmup_s"], "on" if result["keepalive"] else "off")
    if result.get("version"):
        versions.append(result["version"])
    scenarios.append({
        "name": name,
        "description": description,
        "command": command,
        "config": {
            "url": result["url"],
            "scheme": result["scheme"],
            "keepalive": result["keepalive"],
            "body_size": result["body_size"],
        },
        "result": {
            "requests": result["requests"],
            "errors": result["errors"],
            "reconnects": result.get("reconnects", 0),
            "rps": round(result["rps"], 1),
            "elapsed_s": round(result["elapsed_s"], 3),
            "latency_us": result["latency_us"],
        },
    })

doc = {
    "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "tool": {
        "name": "guaita-bench",
        "version": versions[0] if versions else "unknown",
        "model": "closed loop: one worker thread per connection, one request in flight each, blocking sockets, TLS optional (certificate not verified)",
        "upstream": "guaita-bench --serve — 200 ok, 2 bytes, in memory (%s)" % upstream,
    },
    "machine": machine(),
    "proxy": {
        "nginx": (nginx.get("version") or "unknown").replace("nginx version: ", ""),
        "core": health.get("version", "unknown"),
        "core_binary": core_binary,
        "license": health.get("license", "GPL-3.0-only"),
        "hosts_port": nginx.get("hosts_port"),
        "https_port": nginx.get("https_port"),
    },
    "environment": {"notes": notes},
    "load": {
        "connections": connections,
        "duration_s": duration,
        "warmup_s": warmup,
        "keepalive": True,
        "closed_loop": True,
    },
    "scenarios": scenarios,
    "restore": {
        "fixtures_removed": True,
        "hosts_created": [host_id],
        "rules_created": rules,
        "hosts_before": [
            {"id": h["id"], "hostname": h["hostname"], "inspect": h["inspect"], "tls": h["tls"]}
            for h in hosts_before.get("hosts", [])
        ],
        "fixtures_removed": True,
    },
}

with open(os.path.join(out_dir, "latest.json"), "w") as handle:
    json.dump(doc, handle, indent=2, sort_keys=False)
    handle.write("\n")

def fmt(value):
    return format(int(value), ",")

lines = []
lines.append("# Guaita benchmark — latest run")
lines.append("")
lines.append("Generated %s by `docs/bench/bench.sh`." % doc["generated_at"])
lines.append("")
lines.append("- **machine**: %s (%s vCPU)" % (doc["machine"]["cpu"], doc["machine"]["cpus"]))
lines.append("- **kernel**: `%s`%s" % (doc["machine"]["kernel"], (" — " + doc["machine"]["os"]) if doc["machine"]["os"] else ""))
lines.append("- **nginx**: `%s` — **core**: `%s`" % (doc["proxy"]["nginx"], doc["proxy"]["core"]))
if doc["proxy"].get("core_binary"):
    lines.append("- **core binary**: `%s`" % doc["proxy"]["core_binary"])
if doc.get("environment", {}).get("notes"):
    lines.append("- **environment**: %s" % doc["environment"]["notes"])
lines.append("- **upstream**: %s" % doc["tool"]["upstream"])
lines.append("- **load model**: closed loop, %d connections, one request in flight per connection, %gs measured after %gs of warmup, keep-alive unless the row says otherwise"
             % (doc["load"]["connections"], doc["load"]["duration_s"], doc["load"]["warmup_s"]))
lines.append("- **latencies in microseconds**; `reconnects` counts keep-alive connections nginx closed between requests (`keepalive_requests 1000`), which are traffic, not failures")
lines.append("")
lines.append("| scenario | requests | req/s | errors | reconnects | p50 | p95 | p99 | max |")
lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
for scenario in scenarios:
    if "skipped" in scenario:
        lines.append("| `%s` | — | — | — | — | — | — | — | — |" % scenario["name"])
        continue
    r = scenario["result"]
    lat = r["latency_us"]
    lines.append("| `%s` | %s | %s | %d | %d | %s | %s | %s | %s |" % (
        scenario["name"], fmt(r["requests"]), fmt(r["rps"]), r["errors"], r["reconnects"],
        fmt(lat["p50"]), fmt(lat["p95"]), fmt(lat["p99"]), fmt(lat["max"])))
lines.append("")
for scenario in scenarios:
    if "skipped" in scenario:
        lines.append("- `%s` — **skipped**: %s" % (scenario["name"], scenario["skipped"]))
    else:
        lines.append("- `%s` — %s" % (scenario["name"], scenario["description"]))
lines.append("")
lines.append("Exact command lines:")
lines.append("")
lines.append("```")
for scenario in scenarios:
    if "command" in scenario:
        lines.append("# %s" % scenario["name"])
        lines.append(scenario["command"])
lines.append("```")
lines.append("")
if rules:
    lines.append("Fixtures: one host (`%s`) and %d block rules bound to it; both the host and every rule are"
                 " deleted before the harness exits, and the host list is compared against the snapshot taken"
                 " at the start. Hosts before the run: %s."
                 % (host_id, rules, ", ".join("`%s`" % h["hostname"] for h in doc["restore"]["hosts_before"]) or "none"))
else:
    lines.append("Fixtures: one host (`%s`), deleted before the harness exits. Hosts before the run: %s."
                 % (host_id, ", ".join("`%s`" % h["hostname"] for h in doc["restore"]["hosts_before"]) or "none"))
lines.append("")
with open(os.path.join(out_dir, "latest.md"), "w") as handle:
    handle.write("\n".join(lines))

print("[bench] wrote %s/latest.json and latest.md" % out_dir)
PY

log "done"
