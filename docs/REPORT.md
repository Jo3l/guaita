# guaita — Managed reverse proxy, with per-host inspection and anti-abuse

**Technical report v2** · 2026-11-25 · supersedes the v1 recommendation (see
`docs/adr/0002-nginx-on-the-path.md`)

---

## 1. Executive summary

**Change of recommendation with respect to v1.** v1 proposed a reverse proxy of our own in
Rust with an optional nginx in front. With the new requirements —*per-host
nginx configuration* and *a Nuxt panel reusing the TransMule UI*— that proposal no longer fits,
for two reasons:

1. **If the panel lets users write nginx directives, nginx has to be on the path.**
   Emulating a subset of nginx and calling it "per-host nginx configuration" is a promise that
   breaks at the third snippet someone copies from the Internet.
2. **The panel comes from TransMule, not from scratch.** TransMule is GPL-3.0 (`LICENSE`, 631
   lines) and adopting that licence for guaita allows **porting** its 17 `S*` components instead
   of rewriting them. The Rust reference prototype studied earlier is discarded on design
   grounds anyway (§3).

**v2 recommendation: nginx on the path + our own core in Rust + a Nuxt panel porting the
TransMule UI, the whole product under GPL-3.0-only.** Concretely:

```
client ──TLS/H3──▶ nginx :443 ──unix socket──▶ core (Rust) ──▶ app
                   (real config, certs,         (inspection, rules,
                    statics, limits)             bans, fine routing)
```

- **nginx** does what it has been doing well for twenty years: TLS, HTTP/3, statics, cache,
  `limit_req`, and **the advanced per-host configuration is real nginx**, validated with
  `nginx -t`.
- **the core** is a small HTTP proxy (about 3,000 LOC at the start) that sits as nginx's
  upstream over a Unix socket: it sees the full HTTP exchange, stores flows per host, applies
  rules and blocks.
- **Nuxt 3 panel in SPA mode** (no SSR): a static build served by nginx, API in the core.
- **No Node, Python, certbot or s6 running.** Two processes, ~40–60 MB RSS.

**What is gained over v1:** real parity with a conventional proxy panel in configuration, certificates and statics;
HTTP/3 and cache for free; and the core shrinks to what nobody else does (inspection + rules +
ban), which is the differentiating part.

**What is lost:** the client TLS fingerprint (JA3/JA4) is no longer available, because nginx
does not expose it in OSS; and there is one extra hop per request (~0.1–0.3 ms) on hosts with
inspection enabled.

**Decided:** licence **GPL-3.0-only** for the whole product (ADR 0005). The panel **ports** the
components and themes of TransMule instead of rewriting them. nginx remains the **only**
third-party component running. Name: **Guaita**. Stack: **Rust in the core, TypeScript in the
panel** (Nuxt 3 compiles to statics; no Node running). The reasoning, with numbers, is in §2.1.

**Effort:** MVP 13–15 weeks —one less than the MIT scenario, which included rewriting the 17
`S*` components—; full product ~6 months. What is **not** taken remains the reference
prototype: its engine does not fit by design, not by licence (§3, §16).

**Names:** `Talaia` is discarded — it is a network traffic analytics company acquired by Auvik,
exactly our sector. Verified candidates in §17.

---

## 2. Requirements and how they are met

| What you asked for | How it is met | Risk |
|---|---|---|
| Create proxy hosts like a conventional panel | A host model of our own + a form in the panel; the core generates the nginx `server{}` and reloads it | none |
| Configure the proxy per host (upstream, scheme, WS, HSTS, force SSL) | Form fields → `proxy_host.conf` template | none |
| Configure the SSL certificate | Our own ACME HTTP-01/DNS-01 (no certbot) + imported + self-signed; renewal and warning | DNS-01 requires provider credentials |
| **Per-host nginx configuration** | **It is real nginx**: a snippet textarea inserted into the `server{}`, validated with `nginx -t` and with the exact error returned to the panel | snippets that break `if`/`location` are rejected; the user has to be educated |
| See requests in real time, **separated per host** | The core labels every flow with the `vhost_id` that nginx passes to it; SSE + a list filterable by host | memory cost; per-host limits |
| Rules over requests with actions (redirect, block, errors) | Our own engine: attribute rules + behaviour counters per IP, with immediate actions and with TTL | false positives → simulator and dry-run |
| GPL-3.0-only licence | The whole product under GPLv3; the panel ports TransMule's GPL-3.0 code | nothing **AGPL** can enter (§16) |
| Vue 3 + Nuxt panel on the latest versions | Nuxt 3 SPA (`ssr: false`, like TransMule), `S*` components **ported** and tron/sark themes | none: it is the same UI code (§15) |
| Run in any environment, e.g. RouterOS | Single container: nginx + core + static UI; armv7/arm64/x86 | armv5 of the hEX Refresh is the weak point (§6) |
| Backend language | **Rust** in the core; TypeScript only in the panel (§2.1) | nobody maintains Rust today: the learning curve is accepted |

---

## 2.1 Stack and language decision

**Core in Rust. Panel in TypeScript. Node does not run in production.**

| Criterion | Rust | Node/TS | Go (alternative) |
|---|---|---|---|
| RSS at rest (proxy + capture) | **12–25 MB** | 60–120 MB | 20–35 MB |
| Startup until serving | **< 50 ms** | 300–800 ms + JIT warm-up | < 50 ms |
| Image | **15–20 MB** (scratch/alpine) | ~130 MB of runtime + 50–100 MB of `node_modules` | 20–30 MB |
| Multi-arch | static musl, armv7/arm64 | armv7 heavy, armv5 impossible | static |
| GC pauses | none | yes | yes |
| Attack surface | no runtime and no dynamic dependencies | runtime + dependency tree | single binary |

The router has **256 MB–1 GB for everything**: RouterOS, nginx, the core and the flow store.
With Node, the runtime eats the budget before processing a single request. Docker changes
none of that: the container shares the router's RAM, it only solves packaging.

TypeScript stays where it contributes and where you will work the most: **the panel**. Nuxt
compiles to statics and at runtime there is no Node.

If one day the core has to be maintained by someone who does not write Rust, the alternative is
**Go** (+10–15 MB, same static-binary model). Node is not an alternative *for the core on this
hardware*, and not out of preference: it does not fit.

Core stack: `tokio`, `hyper`/`axum`, `rustls` (only towards the upstream), `rusqlite`,
`serde`, `liquid`, `arc-swap`, `instant-acme`, `tracing`, `prometheus`.

## 3. The Rust reference prototype: what it is and what can be taken

A GPL-3.0-only forward debugging proxy, v0.6.0, ~33,500 LOC Rust + 3,600 LOC of vanilla UI:
`CONNECT`, MITM with a local CA, JA4/JA3 fingerprint, flow capture with a memory budget, TOML
rules, breakpoints, Rhai scripts, HAR, replay, WebSocket, gRPC, embedded UI.

**Reuse verdict (code):** not used: its engine is built around `CONNECT` and does not fit.
**Reuse verdict (design):** high, studied for ideas only; no code is copied:

| Idea | How we use it |
|---|---|
| Bounded `Tee` that copies bodies without breaking streaming | same pattern in the core (copy up to N bytes, keep forwarding) |
| Memory budget with a ring and eviction of finished flows | same model: `max_flows` + `max_memory` |
| Versioned `Flow` schema and SSE for real time | same JSON contract, so that the UI ideas are portable |
| Rules with match + single action and reload on file change | same data model, but in YAML and with counters |
| Control plane with a token, validated `Host`/`Origin` and strict CSP | the security design is inherited, not the code |

Its engine is built around the `CONNECT` tunnel (one upstream per tunnel, on-the-fly CA, no
vhost table): it serves as a donor of ideas, not as the base of the core.

---

## 4. The conventional proxy panel: what is studied and what is our own

The conventional proxy panel is **MIT**, ~28,500 LOC. It is a reference for which directives
matter and in what order; no code is copied.

| Piece | Is it used? |
|---|---|
| Templates | **Not copied**: we write our own (5 templates of ~40 lines) |
| Data model (proxy/redirect/dead/stream/cert/access_list/user/audit) | **No**: our own schema |
| `nginx -t` → write → `nginx -t` → reload pattern, with rollback and `offline` state | **Yes, the pattern**: validate before applying, with rollback and `offline` state |
| Stack (Node + Debian + s6 + certbot, ~250 MB RSS) | **No**: it contradicts "any environment" |
| React UI | No: the panel is in Nuxt for consistency with TransMule |

Writing our own templates costs 3–4 days more than adapting theirs, and in exchange we do not
inherit their field model or their decisions.

---

## 5. Why nginx is on the path

### 5.1 What it contributes

- Mature TLS: sessions, OCSP stapling, ciphers, HTTP/3 (QUIC), `ssl_preread`.
- Statics and cache: `sendfile`, `open_file_cache`, `proxy_cache`.
- Edge concerns already solved: `limit_req`, `limit_conn`, `auth_basic`, `map`, `geo`, `real_ip`,
  gzip/brotli, `sub_filter`.
- **The configuration the user writes is real**, with its documentation and its examples.
- An official ACME (`ngx_http_acme_module`, HTTP-01) that we will not use — ours is better,
  since it also does DNS-01 — but which shows that the ecosystem is heading this way.

### 5.2 What it costs

| Cost | Magnitude | Mitigation |
|---|---|---|
| One extra hop per request | ~0.1–0.3 ms loopback/Unix socket | per-host "inspect" toggle: off = nginx goes straight to the app |
| Two processes | +12–20 MB RSS | the core is PID 1 and supervises nginx |
| Two sources of truth (vhost in nginx and in the core) | confusion if edited by hand | the core **is** the only writer of `/data/nginx/`; manual editing disabled by default |
| nginx reload to apply changes and bans | 10–50 ms, does not drop connections | ban batch every 5–10 s, at most 1 reload per window |
| No client JA3/JA4 | real loss | document it; the TLS fingerprint is a forward-proxy feature, not an edge one |

### 5.3 The alternative we discarded (and why)

A core of our own terminating TLS (without nginx) would have to add: SNI, an ACME server,
statics, cache, limits, HTTP/3, and **a subset of nginx directives**. That is 6–8 weeks more and
the result will always be *almost* nginx, which is the worst possible position: the user copies a
snippet, it does not work, and it is our fault.

---

## 6. RouterOS with two processes

### 6.1 What still holds true

- Containers only on **arm, arm64, x86**; `device-mode` with physical confirmation; no compose;
  no usable netfilter; data on external disk; `memory-high`/`memory-max`; "Layer2" mode
  equivalent to `--network host`.
- MikroTik's own official example runs nginx in a container.
- hEX Refresh (EN7562CT) only accepts **arm32v5**.

### 6.2 Real budget

| Component | RSS at rest | Notes |
|---|---|---|
| nginx (Alpine, 1 worker) | 10–20 MB | grows with `proxy_cache` and connections |
| core (Rust) | 15–25 MB | + flow store (8 MiB by default on router) |
| static UI | 0 | served by nginx from disk |
| **Total** | **30–50 MB** | viable on 256 MB; comfortable on RB5009 (1 GB) |

### 6.3 The weak point: armv5

Alpine does not publish `arm/v5` images. For the hEX Refresh, nginx and the core have to be
compiled for `armv5te` with musl (`-Zbuild-std` in Rust). It is a spike, not a promise. Default
decision: **official support for armv7/arm64/x86; armv5 "experimental, no guarantee"**.

---

## 7. Architecture

```
                    ┌───────────────────────────── container / host ─────────────────────────────┐
   :80  ───────────▶│ nginx                                                                      │
   :443 ─TLS/H3────▶│  ├─ /.well-known/acme-challenge/  → /data/acme (ACME)                      │
                    │  ├─ /admin/                       → static UI (Nuxt SPA)                   │
                    │  ├─ static assets                 → disk (no inspection)                   │
                    │  └─ location /  ──unix socket──▶ core ──▶ vhost upstream                   │
                    │                                   │                                        │
                    │                                   ├─ FlowStore (ring, per host)            │
                    │                                   ├─ rules + actions                       │
                    │                                   ├─ ban engine ──▶ nginx (geo map)        │
                    │                                   │              └─▶ RouterOS (REST)       │
                    │                                   ├─ SQLite (/data/guaita.db)              │
                    │                                   └─ API + SSE (/admin/api)                │
                    │ nginx config: /data/nginx/*.conf (generated, validated by core)            │
                    └────────────────────────────────────────────────────────────────────────────┘
```

### 7.1 The two modes per host

| Mode | Path | What is gained | What is lost |
|---|---|---|---|
| `inspect: on` (default) | nginx → core → app | capture, rules with body, ban with context | ~0.2 ms and store memory |
| `inspect: off` | nginx → app | maximum performance, zero flow memory | no traffic view and no body rules; bans still apply in nginx |

The off mode is not decoration: it is what makes it possible to put a static CDN or a video on
the same proxy without paying the price of inspection.

### 7.1.1 Multiple destinations per host

A host can have up to 16 destinations (`upstreams: [{url, weight, backup}]`) with strategy
`round_robin` (smooth distribution by weights), `least_conn` or `ip_hash`; `upstream` remains
the shortcut for a single destination. **With inspection off** nginx does the balancing:
`upstream guaita_<id> { … }` and `proxy_pass http://guaita_<id>` are rendered. **With
inspection on** the client is the core, so it does the balancing (`balance.rs`): weights,
in-flight requests, `backup` destinations, it sets the failing destination aside for 10 s and
retries on another one the requests without a body, which is what `proxy_next_upstream` does in
nginx. Active health checks are out of scope: nginx on its own only offers the passive
criterion (`max_fails` / `fail_timeout`), and that is what is used here.

### 7.1.2 Certificates

The store is `/data/certs/<id>/{fullchain,privkey}.pem` (0600). A host is born with a self-signed
certificate (`rcgen`, CN = hostname, SAN = hostname + alias); `PUT /api/hosts/:id/certificate`
accepts a PEM pair of your own and `POST /api/hosts/:id/acme` requests one from an ACME CA. The
HTTP-01 challenge is solved in nginx from `/data/acme/.well-known/acme-challenge/` —one
`location` in every `server{}`— so that validation does not depend on the application behind it
nor on inspection being enabled. The ACME account lives in `/data/acme/account.json` and renews
itself every 6 h when less than 30 days are left before expiry.

### 7.2 A request, step by step

1. nginx terminates TLS, picks the `server{}` by SNI/Host and applies `limit_req`, headers, etc.
2. If the host has inspection, `location /` does a `proxy_pass` to the Unix socket with
   `X-RW-Host-Id` and `X-Forwarded-For/Proto`.
3. The core resolves the vhost by that id (it does not trust `Host` for routing, only for
   display), checks blocklist and access lists.
4. It builds the flow (`flow_id`, timings, headers) and publishes it over SSE.
5. It applies request rules: they can respond (`403`, `301`, `503` with their own body),
   rewrite headers, map to another upstream or delay.
6. It forwards to the vhost's upstream (HTTP/1.1, or h2 for gRPC) with a bounded `Tee`.
7. When the response ends, it publishes the complete flow and updates ban counters.
8. If the engine decides to block, it writes the IP into `/data/nginx/bans.map` and reloads
   nginx in batches; optionally it pushes to RouterOS.

### 7.3 Details that avoid surprises

- **Unix socket** (`/data/run/core.sock`) instead of TCP: no port is exposed and the core knows
  that the only possible source is nginx.
- **Real IP**: the core takes the client from `X-Forwarded-For` (last untrusted IP) and only
  accepts that header from the socket.
- **Streaming**: nginx honours the upstream's `X-Accel-Buffering: no`; the core propagates it if
  the app sends it, and there is a per-host toggle for SSE.
- **gRPC**: nginx uses `grpc_pass unix:/data/run/core.sock` on gRPC hosts; the core speaks h2c
  on that route and h2 towards the app.
- **WebSocket**: `proxy_http_version 1.1` + `Upgrade`/`Connection` generated by the template.
- **Large bodies**: `client_max_body_size` and `proxy_request_buffering` per host, exposed in
  the form.

---

## 8. nginx configuration: generation and editor

### 8.1 Generation

```
model (SQLite) ──▶ template ──▶ /data/nginx/hosts/<id>.conf
                            └─▶ nginx -t
                                  ├─ ok    → atomic mv + reload (debounce 2 s)
                                  └─ error → not written, stderr is kept and the host
                                             stays "offline" with the error, serving the
                                             last valid configuration
```

- Five templates of our own: `proxy_host`, `redirect_host`, `dead_host`, `stream` (v1.5) and the
  partials `_listen`, `_certificates`, `_tls`, `_hsts`, `_access`, `_bans`.
- The generated `server{}` points to the core over the Unix socket and passes `X-RW-Host-Id`.
- The last valid configuration per host is kept; a change that breaks it reverts by itself.

### 8.2 The advanced snippet: modern, not a textarea

The user who wants their own directives writes **real nginx**, but with tools:

| Piece | Implementation |
|---|---|
| Editor | **CodeMirror 6** with the nginx mode from `@codemirror/legacy-modes` (MIT, 6.5.5, verified) — lightweight, no Monaco |
| Live validation | 500 ms debounce → the complete `server{}` is rendered and `nginx -t` is run against a temporary file; the result comes back with the **snippet line**, not the generated file's line |
| Diagnostics | translation of nginx errors: `unknown directive` → "does not exist in this build" (with the module list from `nginx -V`); `invalid number of arguments` → expected signature; `duplicate` → conflict with what the form generates |
| Visible version | permanent badge with `nginx -v` and the compiled modules, next to the editor and on every vhost. The user knows which version they are writing against |
| Result view | "final config" tab with the complete `server{}` and the snippet highlighted in its place |
| History | every save versions the snippet; diff between versions and one-click rollback |
| Library | curated snippets (SPA fallback, cache, rate-limit, CORS, basic auth, redirects, WebSocket) with the version they were tested on |

**Snippet isolation.** A snippet with unbalanced braces could close the `server{}` and inject
global configuration affecting other vhosts. Before validating: brace balance is checked,
first-level `server`/`http`/`stream`/`events` directives are rejected, and the number of
`server{}` blocks in the complete config is verified to match the number of hosts. If it does
not add up, it is not applied.

### 8.3 Updates without surprises

When the image changes (new nginx version):

1. The new binary is run against **all** generated `server{}` blocks, in a temporary directory.
2. If all of them pass, the switch is made. If any fails, the update stops and the panel lists
   the affected vhosts with the error and the origin version.
3. The user decides: fix the snippet, disable the host or stay on the previous version.

This turns "warn me about the version" into "I will not break anything when updating", which is
what is really needed.

### 8.4 Details that bite

| Detail | Rule |
|---|---|
| `geo` only exists in the `http` context | the ban map is included in `http` and the `server{}` blocks query it with `if ($blocked) { return 403; }` |
| `include` with relative paths | all paths are generated **absolute**; the nginx prefix and the core prefix do not have to match |
| `if` is dangerous | only with `return` or `rewrite ... last`; never with `proxy_pass` |
| Rotating a certificate | certificate and config are replaced **in the same transaction**: deleting the cert before the reload is an outage |
| Reload | 2 s debounce for host changes, 5–10 s batch for bans, cap on reloads per minute |
| Config test | always `nginx -t -c /data/nginx/nginx.conf` (complete config), never the loose file |
| Block count | after rendering, the number of `server{}` blocks must equal the number of active hosts |

### 8.5 What will not be done

- **An nginx parser of our own to validate semantics.** `nginx -t` is the truth; any parser we
  write will lie before nginx does.
- **A complete visual nginx editor.** The form's directives are covered and the rest goes to
  the snippet; trying to represent all of nginx in forms is a different and worse product.

## 9. Certificates

- ACME of our own in the core (`instant-acme`), **without certbot**:
  - **HTTP-01**: writes the token into `/data/acme/`, nginx serves it from a global `location`
    that comes before the vhosts. Requires :80 to be reachable.
  - **DNS-01**: Cloudflare and deSEC in v1; the rest through the `DnsProvider` interface. Needed
    for wildcards and for CGNAT/dynamic IP.
  - **TLS-ALPN-01**: discarded (nginx would need the certificate before having it).
- Renewal at 30 days, 3 attempts/day for 3 days, persistent warning in the panel and webhook.
- The new certificate is validated (chain + key + SAN) before entering the config; the previous
  one keeps serving until the successful reload.
- Keys in `/data/certs/<id>/` with 0600; never in the database; exportable only with explicit
  confirmation.
- Imported and self-signed: same flow, without ACME.

---

## 10. Per-host inspection

- Every flow carries `vhost_id`, `host`, `scheme`, `client_ip`, method, path, status, timings,
  bytes, and bodies up to `--body-limit` (1 MiB by default, configurable per host).
- Decoding of `gzip`, `deflate`, `br`, `zstd` on the copy, never on the real flow.
- Real-time view over SSE, with a host selector and "all"; filters by text and by fields
  (`host:`, `status:5xx`, `method:POST`, `ip:`, `path:`).
- Retention: in-memory ring with two caps (`max_flows`, `max_memory`). On RouterOS, 8 MiB by
  default; on a server, 128 MiB. Optional: dump to rotated HAR files in `/data/flows` to
  preserve sessions.
- Privacy: configurable redaction of headers (`authorization`, `cookie`, `set-cookie`) and of
  patterns in bodies; by default they **are** redacted in the UI and in exports.

---

## 11. Rules and actions

Two families in the same file and the same UI, because in practice they are the same thing:

### 11.1 Attribute rules (immediate)

```yaml
- name: bloquear-wp-login
  enabled: true
  when:
    host: "*.example.com"
    path: "^/wp-login\\.php"
  then:
    action: status
    status: 404
    body: "not found"

- name: api-a-staging
  when: { host: "api.example.com", path: "^/v1/" }
  then:
    action: map_remote
    upstream: { scheme: http, host: 10.0.0.5, port: 8080 }
    rewrite_path: { from: "^/v1", to: "/v2" }

- name: forzar-https
  when: { scheme: http }
  then: { action: redirect, status: 308, to: "https://$host$request_uri" }
```

### 11.2 Behaviour rules (response phase, counted per IP)

```yaml
- name: fuerza-bruta-login
  when:
    path: "^/(login|admin)$"
    status: [401, 403]
    count: 10
    window: 60s
    group_by: ip
  then:
    action: ban
    ttl: [1h, 6h, 24h, 7d]     # escalation on repeat offence
    max_per_day: 3
  dry_run: true                 # first week
```

### 11.3 Available actions

| Action | Effect | Where it is applied |
|---|---|---|
| `block` | closes or returns 403 | core (and nginx if it is a ban) |
| `status` | arbitrary status + body | core |
| `redirect` | 301/302/307/308 with a URL template | core |
| `rewrite_headers` | set/add/remove/replace, request or response | core |
| `rewrite_body` | regex or JSON path, with a size limit | core |
| `map_remote` / `map_local` | changes the upstream or serves a file | core |
| `delay` / `throttle` | latency or bandwidth | core |
| `ban` | blocklist with TTL and escalation | core + nginx + RouterOS |
| `notify` | webhook, ntfy, email | core |

### 11.4 Engine safety

- **Simulator**: "test this rule against the last N flows" before enabling it. It is the tool
  that prevents disaster.
- `dry_run` per rule and global; every decision stores evidence (rule, score, 5
  sample requests).
- Allowlist that always wins: loopback, configurable private ranges, administration IPs,
  and nginx's own IP.
- A manual ban cancels the automatic one for that IP until it expires or is deleted.
- Hard limit on tracked IPs (LRU, 100k by default ≈ 12 MB).

### 11.5 Built-in rules

The engine starts with seven example rules loaded (`/data/rules.json`), which are both the
answer to "what can be done with this?" and the common-exploits protection a site needs:

| Rule | When | Action |
|---|---|---|
| `exploits-paths` | `.git`, `.env`, `.htaccess`, backups, phpMyAdmin | `404` |
| `exploits-sqli` | `union select`, `concat(` in the query | `403` |
| `exploits-injection` | XSS in the query, `GLOBALS`, `proc/self/environ`, `base64_decode(` | `403` |
| `exploits-traversal` | `../` in the path and SSRF in parameters | `403` |
| `login-bruteforce` | 3 failures 401/403/429 in 30 min per IP, login anywhere in the path | ban 1 h → 6 h → 24 h → 7 d |
| `scanner-404-storm` | 20 responses of 404 in 10 min per IP | ban 1 h → 6 h → 24 h → 7 d |
| `scanner-agents` | User-Agent of nikto, nuclei, sqlmap, gobuster, nmap… | ban 24 h, **in simulation** |

The built-in ones can be edited and disabled, but not deleted: they are living documentation of
the engine. `scanner-agents` ships in `dry_run` on purpose — first it counts and shows what it
would have blocked, and only then is it enabled. The panel has a simulator that tests any rule
against recent flows without touching counters or bans.

The `scanner-404-storm` rule has the largest false-positive risk of the set —a page with several
broken links can leave a trail of 404s— so it is worth running it in simulation on a site with
plenty of broken URLs, or raising the threshold, before trusting its bans.

### 11.6 Where a rule runs: the log, or the request

An action decides how far the core has to be in the path:

| Actions | Source | Works with `inspect: off` |
|---|---|---|
| `ban`, `log` | nginx's traffic log (`logs/nginx-traffic.log`), read by the tailer | **yes** |
| `block`, `status`, `redirect`, `dom` | the request/response itself, inside the core | no |

`ActionKind::needs_inspection` is the single definition of that split, and the panel repeats it
(`utils/rules.ts`) to label a rule "needs inspection" and mark it inactive on a host where it
cannot run.

**The log is the source for the status rules on every host.** `observe_log` counts them from the
line nginx wrote, which is the only record of what actually happened: it includes nginx's own
responses, so the `401` of `auth_basic` (the Access lists, answered in the access phase, before
proxying) is counted too — `login-bruteforce` catches it whenever the protected path matches its
list (`/admin`, `/login`, `wp-admin`…), and a rule without a path condition catches all of them.
The same call evaluates the `ban`/`log` attribute rules of hosts **without** inspection; on an
inspected host those already ran in `check_request`, and counting them again would halve every
threshold. With the traffic log switched off (`/data/logging.json`), the request path counts
instead (`observe_response`): the counters never have two sources at once.

The price of not inspecting is the delay: the tailer polls every 2 s and `bans_loop` flushes the
bans to nginx's `geo` map every 5 s, so a scanner is cut ~7 s after crossing the threshold instead
of instantly. It is the trade-off any log-driven ban tool makes.

The line carries `$host`, not the host id: `HostStore::route_for` resolves it (hostname, aliases,
and the default host for an invented name — nginx serves unknown names from the default server,
which is why a scanner knocking with a made-up `Host` is still counted). The log format also carries
`$http_user_agent`, `$args` and `$msec`, so agent and query conditions work from the log and the
simulator can place each line in time; it has no request body, which is why `dom` rules can never
run there.

The simulator uses the same lines: it reads the last 2 MiB of the log into the shape the rule
engine already understood, so a rule can be tried against hosts without inspection and against
nginx's own responses. The core's flow store (which only exists for inspected hosts) is the
fallback when the log has nothing usable, and the answer says which one it used. The allowlist is
applied in both: an IP that can never be banned is not offered as an offender.

Path conditions are regular expressions searched over the path, so they are unanchored unless the
pattern says otherwise: `login` matches `/loquesea/login`, while `^/login` does not. The builtin
login rule matches its segments at any depth (`(^|/)(login|…)(/|$)`), which is what makes it work
behind a prefix.

A builtin whose **conditions** change —not only its text— is upgraded by `previous_conditions`:
a stored rule that still carries the old factory value was never edited and adopts the new one; a
rule somebody tuned is left alone.

---

## 12. Enforcement of blocks

| Layer | Mechanism | Available in |
|---|---|---|
| core | O(1) blocklist lookup, `403`/`444` | always |
| nginx | `geo $rw_blocked { include /data/nginx/bans.map; }` + `if ($rw_blocked) { return 403; }`, batch reload | always (it is our nginx) |
| RouterOS | `PUT /rest/ip/firewall/address-list` with `timeout`, `drop` rule in `input` | RouterOS container |
| nftables | `guaita_block` set with `timeout` | host with `CAP_NET_ADMIN` |
| Threat-intelligence feeds | push to LAPI / consuming lists | optional interoperability |

The block in nginx cuts before reaching the core (cheaper) and survives a restart of the
core. The RouterOS one cuts in the router's firewall, at line rate. All three can be used
at the same time.

Implemented in v1: core and nginx. The core answers `403` instantly; a loop every 5 s dumps
the active bans to `/data/nginx/bans.map`, validates with `nginx -t` and reloads (cap of 8
reloads per minute, no reload if the map did not change). The edge block is not applied to the
panel's `server{}`: a ban cannot leave the operator without administration. RouterOS and
nftables are left for F6.

---

## 13. Data model

Same as v1 (SQLite, WAL), with three changes: `proxy_host.inspect`, `proxy_host.advanced`
(nginx snippet) and `proxy_host.upstream_headers` (JSON). Tables: `proxy_host`,
`redirect_host`, `dead_host`, `stream`, `certificate`, `access_list`, `user`, `audit_log`,
`ban_event`, `blocklist`, `rule`, `setting`.

Bodies do **not** go into the database. Flows live in memory; optionally they are dumped to HAR
in `/data/flows`.

---

## 14. API

```
GET    /api/health                       status, version, uptime, vhost ports
GET    /api/auth/status                 pending setup, session, email, TOTP
POST   /api/auth/setup                  first access: email + password
POST   /api/auth/login                  email + password + TOTP if enabled
POST   /api/auth/logout                 closes the session
POST   /api/auth/recover                single-use link by email
POST   /api/auth/reset                  new password with that link
GET    /api/auth/passkeys                passkeys of the session account
POST   /api/auth/passkey/register/start  challenge to add a passkey (session)
POST   /api/auth/passkey/register/finish verifies it and stores the public key
POST   /api/auth/passkey/login/start     challenge for the account's passkeys
POST   /api/auth/passkey/login/finish    verifies the assertion and opens the session
POST   /api/auth/passkey/remove          forgets a passkey
GET    /api/auth/devices                 remembered browsers of the session account
POST   /api/auth/devices/revoke          the code is asked again on that browser
GET|POST|PATCH|DELETE /api/hosts[/:id]  + /enable /disable /validate
GET    /api/hosts/:id/history           host versions (metadata)
GET    /api/hosts/:id/history/:v        full host at that version
POST   /api/hosts/:id/rollback/:v       restores and applies that version
GET    /api/hosts/:id/certificate       CN, issuer, SAN and expiry of the certificate
PUT    /api/hosts/:id/certificate       uploads the PEM pair (cert + key)
POST   /api/nginx/preflight             nginx -t per vhost, without touching the config
GET    /api/hosts/:id/config            generated nginx config (read-only)
GET    /api/certificates  POST /api/certificates  POST /api/certificates/:id/renew
GET    /api/flows?host=&status=&q=&limit=&after=
GET    /api/flows/:id
GET    /api/events                      SSE
GET|POST|PATCH|DELETE /api/rules[/:id]  POST /api/rules/:id/simulate
GET    /api/rules/export                the library as a rule pack (attachment)
POST   /api/rules/import                reads a pack; ?replace=1 updates by name
GET|POST|DELETE /api/bans[/:ip]
GET    /api/bans/history                bans already served or lifted (ban-history.json)
GET    /api/stats/history?hours=        per-minute traffic (dashboard)
GET    /api/stats/monitor?hours=        traffic + latency + live top talkers
GET    /api/logs?host=&type=access|error&lines=
GET    /api/settings PATCH /api/settings
GET    /api/backup    POST /api/restore
GET    /metrics  /healthz  /readyz
```

---

## 15. Panel: Nuxt 3 + TransMule components

### 15.1 What is in TransMule (measured)

- Nuxt **3.21.1**, Vue **3.5.29**, SPA (`ssr: false`), Sass, optional i18n.
- 17 `S*` components (~954 LOC): `SButton`, `SInput`, `SInputNumber`, `SSelect`, `SSwitch`,
  `SCheckbox`, `SFormItem`, `SDialog`, `STable`, `STabs`/`STabPane`, `STag`, `SAlert`,
  `SLoading`, `SProgress`, `SContextMenu`, `SDivider`, `SPagination`.
- Themes through CSS variables `--s-*` with `[data-theme="..."]`: the nine TransMule themes and
  the two pairs guaita ships (`rustgrid-light`/`-dark`, flat neutral + rust, and
  `vervet-light`/`-dark`, the brand palette with turquoise, coral and slate). The flat two share
  the flat shell in `_flat.scss`; each mode is its own entry in the picker.
- The components **have no app dependencies**: only Vue. They are portable as-is.

### 15.2 Licence: it is ported, not rewritten

`TransMule/LICENSE` is **GPL-3.0** and the whole guaita product is too (ADR 0005), so
`components/s/*.vue`, `_themes.scss` and `useTheme.ts` are **copied as-is** into the panel: there
is no derivative work to avoid, it is the same licence from the same licensor.

| Piece | LOC | Work |
|---|---|---|
| 17 `S*` components | ~950 | 0: they are copied; only the import paths are adjusted |
| tron + sark themes | ~120 CSS variables | 0: `_themes.scss` is copied and the two v1 themes are kept |
| Layout, tables, modals | known pattern | designed with the same components |

The same API is kept (`<SButton variant="primary" :loading>`), so that the panel and
TransMule share not only the look but the code: a fix in one `S*` works for both.

### 15.3 How it is served

- `nuxt generate` → statics in `/data/ui/`, served by nginx at `/admin/`.
- No Node running: a requirement for RouterOS and for not dragging 200 MB along.
- API on the same origin (`/admin/api/...` → core over the socket), no CORS.
- **The About intro's media is fetched, not shipped**: its bitmap font, orb, CRT overlay and music
  (~2.2 MB) live in the repository (`about-assets/`) and are served from it through jsDelivr, pinned
  to the release tag with the branch as the fallback (`panel/utils/constants.ts`). They used to ride
  in the image; the installation has to fit on a router, and this is the only screen that can lose a
  feature without losing function. Without a route out the scene still runs — starfield, a plain orb
  and silence — and the track is built paused, so the tab never makes noise on arrival.
- tron and sark in v1; later `rustgrid-light` (the default) and `vervet`. The theme selector is a
  local preference (localStorage), as
  in TransMule.

### 15.4 Monitoring

- nginx writes a JSON traffic log (`host`, `status`, `bytes`, `rt`, `ut`, `method`, `uri`,
  `ip`; `escape=json` so a path cannot shift the fields) and `stats.rs` folds it into one point
  per minute. A minute with no traffic is a **zero**, not a straight line from the sample
  before it, and the series ends at the current minute.
- Latency is bucketed (1 ms … 10 s): p50/p95 are the upper bound of the bucket the percentile
  falls in, the maximum is measured, and the upstream time is summed when nginx retried.
- nginx publishes its own counters over `stub_status` on a Unix socket inside the data root
  (`nginx/status.sock`): no port, nothing to expose, and only the core can open it.
- `GET /api/stats/monitor?hours=&host=` returns the series plus the top paths and addresses of
  the last hour. Those live in memory only and are capped, so a scan cannot grow them.
- The breakdowns come from the same line: exact status codes, `$server_protocol`,
  `$ssl_protocol`, `$request_length` (bytes received), `$upstream_status`, and `$http_user_agent`
  with `$args` and `$msec`, which the rules and the simulator read from the log (§11.6). Counting
  them per
  host costs a `BTreeMap` per host and minute; the minute total is the sum of its hosts, so the
  `host` filter narrows the series, the totals and the breakdowns with one code path.
- `$upstream_status` separates "the backend answered 500" from "nothing answered and nginx
  returned 502/504", which is the difference between a broken app and a dead one.
- The panel's own requests are excluded (`access_log off` in the administration server), so a
  page that refreshes every five seconds does not chart itself.
- The panel lists the exact codes, the HTTP and TLS mix, bytes in and out, the connections
  nginx dropped (`accepts - handled`) and the three upstream outcomes, all filterable by host.
- The same tailer keeps a bounded **recent request ring** (5000 entries, clipped strings, about
  4 MiB ceiling) for the **Access logs** page and the **IP inspector** (`/api/stats/requests`,
  `/api/stats/ip/{ip}`). It is memory only and is seeded from the tail of the traffic log on boot.
- **Muted IPs** (`/data/muted.json`, up to 20 canonical CIDRs) hide matching traffic from the
  detailed views and the busiest-IP list; the minute aggregates keep counting every request because
  they have no per-IP contribution.
- **Error logs** parses `nginx-error.log` into a bounded ring and groups lines into problems by a
  masked signature (`error_logs.rs`, `/api/error-logs[/problems]`), with the Problems and Lines tabs
  in the panel. The ring, the signature mask and the grouping are our own; no database engine is
  brought along: one Rust process, JSON state and two static Nuxt pages.
- **Geolocation** (`geoip.rs`) answers the geolocation card from the server side with an
  optional **MaxMind GeoLite2 City + ASN** pair, downloaded on demand with a free license key
  (Settings → Geolocation, `/data/geoip.json` 0600, never returned) into `/data/geoip` and
  memory-mapped, so the image does not grow and the updater refreshes them weekly. With the City
  database loaded the core resolves every traffic-log address locally and `HostMinute` keeps
  capped country/city/ASN maps per minute and host; `/api/stats/monitor` ranks them over the
  chosen range, and the recent request ring carries the geo fields with `country`, `city`, `asn`
  and `asn_org` filters. `useGeo` switches from browser-side ipwho.is to
  `/api/system/geoip/lookup` as soon as City is loaded, so no visitor IP leaves the installation;
  without a key (or with ASN alone) the browser fallback stays and the server geo fields are
  empty. Taking a free MaxMind account is the only external dependency, and it is opt-in.
- The **GeoLite2 databases are not shipped** and no database engine is added: the core keeps its
  JSON state, the image keeps its size, and the MaxMind key is a credential granted to the
  operator under MaxMind's own terms.
- **ASN classification** (`asn.rs`) is read at lookup and aggregate time over the embedded
  MIT bad-asn-list (`assets/asn/hosting_asns.csv`, ~24 KiB in the binary): hosting/datacenter
  networks get `hosting`, everything else `other` (unclassified, not residential; ASN-DROP is
  not applied because Guaita does not keep a snapshot). Requests and `top_asns` carry the class, Monitoring sums
  `traffic_origin` coverage, and Access logs filters by network origin.

### 15.5 Passkeys

- `webauthn-rs` 0.6 (MPL-2.0, compatible with GPL-3.0-only) does the cryptography. A passkey
  replaces password and code: possession of the device plus its fingerprint, face or PIN.
  Password and TOTP stay as fallback, so losing the phone is not losing the account.
- A credential **belongs to an origin**: passkeys need HTTPS and a hostname, and an IP can
  never be a relying-party ID. Reaching the panel at `http://<ip>:8090` keeps password + TOTP;
  the same account has passkeys at `https://<name>` and nowhere else.
- The relying party comes from the request (`Host` + `X-Forwarded-Proto`), or from
  `GUAITA_PUBLIC_URL` when set, which pins the canonical origin. The browser checks that the
  RP ID is a suffix of the page origin, and both are derived from the same `Host`, so a forged
  `Host` only ever produces an instance no browser will use.
- Ceremony state (challenge, account, expiry) lives in memory for five minutes and works once,
  like the sessions; the credential — public key and signature counter — is written to
  `auth.json` with the account.

---

## 16. Licence

### The map

| Component | Licence | Consequence |
|---|---|---|
| **guaita (whole repo)** | **GPL-3.0-only** | whatever enters has to be compatible with GPLv3 |
| **maxminddb crate** | ISC | compatible; reads the optional GeoLite2 `.mmdb` files |
| **GeoLite2 databases** | MaxMind terms (not shipped) | downloaded by the operator with their own key into `/data`, never baked into the image |
| **bad-asn-list** | MIT | embedded CSV for the hosting/datacenter ASN classification; licence next to it in `core/assets/asn/` |
| TransMule (code) | GPL-3.0 | same licence and same licensor: copied without friction |
| nginx | BSD-2 | compatible |
| hyper, rustls, tokio, protox, liquid, instant-acme | MIT/Apache-2.0 | compatible |
| **AGPL-3.0 code** | AGPL-3.0 | **forbidden**: it would force the whole product to AGPL-3.0 |
| **GPL-2.0-only code** | GPL-2.0-only | **incompatible** with GPLv3: not used |
| RouterOS (REST API) | proprietary, but the API is public | use permitted |

### What choosing GPL-3.0 implies

| | MIT + rewrite (discarded) | **GPL-3.0 + ported code** (chosen) |
|---|---|---|
| UI | rewrite 17 components (~1 week) | copy from TransMule (0) |
| Visual divergence from TransMule | it has to be watched by hand | none: it is the same code |
| Inspection engine | our own | our own (the licence does not change the design, §3) |
| Product licence | MIT | GPL-3.0-only |
| Time to MVP | 14–16 weeks | 13–15 weeks |
| Distribution inside proprietary software | possible | no |
| Future commercial edition | possible | possible only by holding the copyright and relicensing |

**Chosen: GPL-3.0-only.** The product is an infrastructure tool delivered as an image and a
binary, not a library: the freedom to integrate it into proprietary software adds nothing today,
and in exchange the whole panel is reused. Being the copyright holder, future relicensing
remains possible.

Obligations assumed from the first commit: `LICENSE` at the root (done), SPDX header
in new files and, on every release, the source of the exact binary (the image publishes the
commit tag).

---

## 17. Name: Guaita

**Decided: `Guaita`.** From Catalan/Valencian *guaita*: "the one who watches, the watchman". Short,
it is pronounced the same in Spanish and in English (`/ˈɡwaj.ta/`), it means exactly what the
product does and it drags along neither "nginx" nor "-proxy".

Availability checked on crates.io, npm and PyPI (404 = free): all three free. The GitHub user
`guaita` exists, but the repository and the image live in your account
(`github.com/jo3l/guaita`, `ghcr.io/jo3l/guaita`), so there is no product collision.

Names discarded and why, so that the discussion is not revisited:

| Name | Reason for discarding |
|---|---|
| Talaia | Talaia Networks, network traffic analytics, **acquired by Auvik**: same sector |
| Portcullis | rejected by the user |
| Vigía | taken on crates.io and PyPI, and "vigia" already means something else in English nautical usage |
| Barbican / Redoubt / Umbral / Mirador | taken in the main registries |
| Farero, Celador, Barbacana, Atalayero | valid; they remain as alternatives if a rename is ever needed |

The project directory has been renamed to `/home/jo3l/www/guaita`.

## 18. L4 streams: what they are and why v1.5

A conventional proxy panel calls "Streams" forwarding **pure TCP or UDP** by port: `port 5432 → 10.0.0.9:5432`.
There is no Host, no path, no headers, no certificate per domain (if the protocol carries TLS, it
is passed through as-is or the SNI is inspected with `ssl_preread`), and therefore **there is
nothing to inspect and no rules to apply** other than a per-IP allowlist.

With nginx on the path, adding it is cheap: a `stream {}` block with `proxy_pass`, its
template and its form. That is why it **drops from "v2" to "v1.5"**: one week, after the MVP,
without touching the core. It does not enter the critical path because it adds nothing to
inspection.

---

## 19. Packaging

| Artifact | Contents |
|---|---|
| Image `ghcr.io/jo3l/<nombre>:latest` | Alpine + nginx + core + static UI, multi-arch (amd64, arm64, armv7) |
| `docker save` for RouterOS | same contents, `arm64`/`armv7` |
| systemd | core binary + the system nginx (or the image with `podman`) |
| `install.rsc` | veth, bridge, NAT, mounts, dst-nat 80/443, API user for bans |

RouterOS, sequence:

```routeros
/system/device-mode/update container=yes
/container/config/set registry-url=https://registry-1.docker.io tmpdir=disk1/tmp
/interface/veth/add name=veth-rw address=172.18.0.2/24 gateway=172.18.0.1
/interface/bridge/add name=containers
/ip/address/add address=172.18.0.1/24 interface=containers
/interface/bridge/port/add bridge=containers interface=veth-rw
/ip/firewall/nat/add chain=srcnat action=masquerade src-address=172.18.0.0/24
/container/mounts/add list=MOUNT_RW src=disk1/guaita dst=/data
/container/add remote-image=ghcr.io/jo3l/<nombre>:latest interface=veth-rw \
    root-dir=disk1/images/rw mountlists=MOUNT_RW name=rw \
    start-on-boot=yes logging=yes memory-high=160M
/ip/firewall/nat/add chain=dstnat protocol=tcp dst-port=80,443 action=dst-nat \
    to-addresses=172.18.0.2
/container/start rw
```

Inside the container, the core is PID 1: it starts nginx, watches its health, reloads it when
the config changes and restarts it if it dies. Neither s6 nor supervisord is needed.

---

## 20. Performance

| Scenario | Target | How it is measured |
|---|---|---|
| Host with `inspect: off` | ≥ 95 % of plain nginx | wrk/h2load, same host |
| Host with `inspect: on`, no rules | ≥ 85 % of plain nginx | same |
| Host with body capture | ≥ 70 %, RSS ≤ 80 MB | same + `ps` |
| Reload with 200 vhosts | ≤ 100 ms | core instrumentation |
| Ban → effect in nginx | ≤ 10 s | test with `nikto` |

These are acceptance criteria, not promises: they are published with the hardware and the version
in `docs/bench/`.

---

## 21. Roadmap

| Phase | Contents | Duration | Output |
|---|---|---|---|
| **F0 Spikes** | nginx + minimal core over a Unix socket with capture; nginx on RouterOS with two processes and measured RAM; armv7 build; reload with 100 vhosts | 2 wk | real numbers or a change of architecture |
| **F1 Core** | HTTP/1.1 + h2c + WS + gRPC proxy, vhosts, `Tee`, FlowStore, SSE | 3 wk | 3 hosts serving with live capture |
| **F2 nginx config** | our own templates, validation, reload, rollback, hosts/redirect/dead, CodeMirror editor with live validation, history/diff, update preflight | 4 wk | create/edit/delete hosts without touching files and with the snippet validated against the real binary |
| **F3 Panel** | Nuxt SPA, ported `S*` components, tron/sark themes, auth+2FA, logs, auditing, backup | 3 wk | 3 vhosts with TLS created in <10 min |
| **F4 ACME** | HTTP-01 + DNS-01 (Cloudflare, deSEC), renewal, warnings | 2 wk | 3 domains renewing on their own |
| **F5 Rules** | engine + actions + simulator + dry-run | 2 wk | rules tested against real traffic |
| **F6 Anti-abuse** | counters, escalation, evidence, nginx geo map, RouterOS, nftables, threat-intelligence feeds | 3 wk | nikto/nuclei blocked with evidence |
| **F7 Packaging** | multi-arch image, RouterOS tar, systemd, `install.rsc`, bench | 2 wk | reproducible installation in 3 environments |
| **F8 Extras** | L4 streams, HAR, replay, WS/gRPC in the viewer | 3 wk | parity with a full debugging proxy viewer |

Total: **~24 weeks** of effective work; with margin, 6–7 months.

---

## 22. Risks

| # | Risk | Prob. | Impact | Mitigation |
|---|---|---|---|---|
| R1 | Two processes do not fit or do not start properly on RouterOS | medium | high | F0 spike with measured RAM and restart; if it fails, a "core with its own TLS" mode for the router only |
| R2 | armv5 (hEX Refresh) does not compile nginx+core | high | low | declare armv5 experimental; armv7/arm64/x86 official |
| R3 | The advanced snippet breaks nginx | medium | medium | `nginx -t` before applying + rollback + last valid config |
| R4 | Frequent reloads due to bans | medium | medium | batch every 5–10 s, at most 1 reload per window, and `nftables`/RouterOS once they exist |
| R5 | False positives from the rules | medium | high | simulator against real flows, dry-run, allowlist, evidence |
| R6 | JA3/JA4 is lost | certain | low | document it as a limitation of the nginx mode |
| R7 | The ported UI code diverges from TransMule as it evolves | medium | low | change it in TransMule first and copy; compare screens side by side |
| R8 | Two sources of truth (nginx edited by hand) | medium | medium | `/data/nginx` managed only by the core; manual editing blocked by default |
| R9 | DNS-01 with providers without a stable API | medium | medium | start with Cloudflare and deSEC; an interface for the rest |
| R10 | Panel exposed by mistake | medium | high | dedicated port, allowlist, no default credentials, 2FA, auditing |

---

## 23. Open decisions

| # | Decision | Options | Recommendation |
|---|---|---|---|
| D1 | Licence | **GPL-3.0-only**, panel ported from TransMule — *decided* | closed |
| D2 | Name | Guaita / Farero / Celador / Barbacana / Atalayero | **Guaita** |
| D3 | Inspection by default | on / off on new hosts | on, with a cost warning; off for statics |
| D7 | Snippet editor | CodeMirror 6 / Monaco / textarea | CodeMirror 6 (lightweight and with an MIT nginx mode) |
| D4 | armv5 | support / experimental / no | experimental, no guarantee |
| D5 | L4 streams | v1.5 / v2 | v1.5 (1 week, after the MVP) |
| D6 | Persistence | SQLite / files | SQLite WAL + TOML export for GitOps |

---

## 24. Appendices

### 24.1 References

- TransMule: `/home/jo3l/www/transmule` (`frontend/components/s/`, `assets/scss/_themes.scss`,
  `LICENSE` GPL-3.0).
- nginx `mirror`: mirrors ignore the response — the reason why inspection lives in the core and
  not in nginx.
- nginx ACME: `ngx_http_acme_module`, HTTP-01 only.
- RouterOS container: arm/arm64/x86, `device-mode`, `memory-high`, Layer2 mode.
- RouterOS REST and address-list with `timeout`.

### 24.2 Figures and their origin

| Datum | Value | Origin |
|---|---|---|
| Reference prototype | 33,500 LOC Rust, 13.8–17 MB binary | measured on the clone and the release assets |
| Conventional proxy panel | 28,500 LOC JS/TS, ~250 MB RSS | measured / third-party guide |
| TransMule UI | 17 components, ~954 LOC, 9 themes | measured |
| Nuxt / Vue in TransMule | 3.21.1 / 3.5.29 | `node_modules` |
| TransMule | GPL-3.0 | its `LICENSE` |
| RouterOS budget | 30–50 MB RSS, 2 processes | design, to be validated in F0 |

### 24.3 Reference projects studied

Historical prototypes and other proxy projects were studied for logic and ideas only; their
clones stay outside this repository. None of their code is copied: the product code is our
own, except the components ported from TransMule under the same GPL-3.0 licence.
