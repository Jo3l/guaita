# AGENTS.md — Guaita

Managed reverse proxy: web panel, per-host traffic inspection and anti-abuse.
nginx on the data plane; its own core in Rust; Nuxt 3 panel.

## Non-negotiable rules

- **Licence GPL-3.0-only.** The whole product (core and panel) is GPL-3.0-only; the text lives in
  `LICENSE`. Code may be **ported** only from our own GPL-3.0 projects (TransMule). Nothing
  **AGPL** or **GPL-2.0-only** is copied: the first would drag the product to AGPL-3.0 and the
  second is incompatible with GPLv3. `research/` is read-only: study the logic, never copy code
  from it.
- **Languages:** core in Rust; panel in TypeScript. **Node does not run in production**: Nuxt
  compiles to static files.
- **Code is always in English**: identifiers, function and test names, comments, log messages and
  commits. Spanish is for the UI strings (i18n), for `docs/` and for talking to the user.
- **nginx is the only third-party component running, with one exception: `cloudflared`**
  (Apache-2.0, Cloudflare's Go binary) when the user configures a tunnel. Do not add Node, Python,
  certbot, s6 or any other binary to the container. The kernel sink uses `nft`, which is the distro's
  own package (`nftables`), not a downloaded binary, and it only runs when the operator turns it on.

## Image and CI

- `docker/Dockerfile` is the production image (multi-stage: panel with Node → Rust core → nginx
  runtime). **Node does not run in production**: `nuxt generate` leaves static files in
  `/usr/share/guaita/panel` and nginx serves them with `alias` (`GUAITA_PANEL_DIR`); without that
  variable the render goes back to proxying the dev server.
- **nginx is compiled from source in the build stage** (`ARG NGINX_VERSION=1.30.8`), not taken from
  the Docker Hub tag: the library image lags behind and the 1.29 branch still carries open
  advisories (HTTP/2 memory corruption, `alias`+`try_files` overflow, TLS 1.3 body loop). The
  module set is fixed there: ssl, v2, realip, auth_request, stub_status, stream, gzip, sub,
  addition and `--with-compat`. mp4, dav and flv are left out (nothing renders them) and HTTP/3
  too (Debian's OpenSSL 3.0 cannot compile it and Guaita does not listen on QUIC). The stage
  asserts `nginx -v` matches `NGINX_VERSION`, so a silent fallback is impossible.
- The image is published **multi-architecture** (`linux/amd64`, `linux/arm64`, `linux/arm/v7`)
  from `.github/workflows/image.yml`. arm/v7 is mandatory: 32-bit RouterOS only accepts that.
  `rust:1-slim-bookworm` and `nginx:1.29-bookworm` publish arm/v7 and nginx is built natively on
  top of that base, so the core is ordinary glibc.
- `tests.yml` installs nginx from the official **stable** repository before `cargo test` (Ubuntu's
  has no `http2 on;` and the tests apply the render with a real `nginx -t`; stable is the branch the
  image compiles). `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` are quality
  gates.
- The build context is trimmed by `.dockerignore` (research/, data/, core/target, node_modules).

## Environment

- **`./dev.sh` is the entry point for development.** It starts nginx + core in a container and the
  panel with HMR; pieces are not started by hand (ADR 0006).
- Development uses `network_mode: host` to see the real interfaces; production is still
  bridge + veth.
- **Public ports** (HTTP/HTTPS) live in `/data/network.json` and are edited in Networking;
  `GUAITA_HOSTS_PORT` and `GUAITA_HTTPS_PORT` are only the initial value (0 in the preference =
  use the environment). Changing them goes through the same nginx pipeline (render → `-t` → reload)
  and is rolled back if it fails. If the container publishes ports with Docker, the host mapping
  changes outside the panel; the administration port is still a boot-time setting.
- Changes under `core/` are recompiled on save; panel changes reload by themselves.
- `core/target` is a volume written by root: `cargo` on the host fails with *Permission denied*.
  Tests and clippy run inside the container:
  `docker exec -e PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin -e CARGO_HOME=/usr/local/cargo -e RUSTUP_HOME=/usr/local/rustup -w /src guaita-dev-guaita-1 cargo test`.
- The entrypoint runs `cargo watch` in the background and `wait`s: with the child in the
  foreground the trap never fires and the container eats Docker's 10 s grace period before SIGKILL.
- `Ctrl-C` stops everything in ~1 s (panel via `lsof`, container via `compose stop`) and keeps
  `data/`; only `./dev.sh reset` wipes volumes and data.

## nginx (the core is the only writer)

- Nobody edits `/data/nginx` by hand. The core renders, validates and reloads.
- Mandatory pipeline: render to `.tmp` → `nginx -t -c /data/nginx/nginx.conf` (the full config) →
  atomic `rename` → reload with a 2 s debounce.
- On failure: the last valid config is kept and the host is marked with the error. A broken save is
  a UI error, never an outage.
- The advanced snippet is hostile input: brace balance, reject top-level `server`/`http`/`stream`/
  `events`, and check that the number of `server{}` blocks equals the number of active hosts.
- `nginx -t` errors are mapped to the **snippet's** line, not the generated file's.
- Certificate and config are replaced in the same transaction.
- `geo` goes in `http`; includes use absolute paths; `if` only with `return`/`rewrite ... last`.
- TLS per host: `force_https` generates **two** blocks (an HTTP one answering 301 and the HTTPS one
  with the app) and the ACME challenge stays on HTTP; `hsts` adds `Strict-Transport-Security` and
  `ocsp` turns on `ssl_stapling` with a `resolver` in the `http` block. The apply's `server{}`
  count accounts for that extra block.
- **HTTP/2 is per host** (`http2`, on by default) and is emitted inside its own `server{}`; `grpc`
  forces it. It used to be global and enabled h2c on every host's clear port.
- **gzip is per host** (`gzip`, on by default): fixed types (text, CSS, JS, JSON, SVG), without
  `text/event-stream` so SSE is not broken. Brotli would need a module the image does not carry.
- **Security headers per host** (`security_headers`): hides `Server`, `X-Powered-By` and the ASP.NET
  banners with `proxy_hide_header`, then adds `X-Content-Type-Options`, `Referrer-Policy`,
  `X-Frame-Options`, `Permissions-Policy` and `Cross-Origin-Opener-Policy`; a custom response header
  of the same name wins and is emitted only once. `hsts_subdomains` adds `includeSubDomains` to HSTS.
- **Custom locations have an access mode** (`locations[].access`: `proxy` default, `lan_only` allows
  the local networks and denies everything else, `deny` answers 403 without reaching the app);
  `lan_only` and `deny` need no upstream. The host form's app presets (`panel/utils/hostPresets.ts`)
  only fill scheme and port, and `POST /api/hosts/test-upstream` checks TCP reachability.
- **Unknown SNI** with TLS hosts but no TLS default server emits a `default_server` that does
  `ssl_reject_handshake on` so no certificate is shown for an unknown name; the apply's `server{}`
  count includes it.
- **Country policies can drop** (`action: drop` → `444`) besides `block` (403) and `challenge` (418).
- **Origin and X-Forwarded-Host per host** (`origin: external | internal | custom`,
  `forwarded_host: client | internal | custom`): apps compare `Origin` with `Host`, and a
  trusted-proxy app resolves the host from `Forwarded`, then `X-Forwarded-Host` and only then
  `Host` (code-server answers 403 to the WebSocket handshake, with an empty body, when they
  disagree), so the three have to agree. `external` + `client` is the default and what nginx proxy
  manager does: the browser's values arrive untouched, port included (`$http_host`, not `$host`,
  which drops it). `internal` sends the app's own address in `Host` and `Origin` through a
  `map $http_origin $guaita_origin_N` in `http{}` —numbered, because a host id contains hyphens and
  an nginx variable cannot— with an empty key so a server-to-server call without `Origin` does not
  get one invented; it needs `forwarded_host: internal` too, or the public name left in
  X-Forwarded-Host still breaks code-server. `custom` changes only that header (empty = not sent)
  and the value is validated against injection. Custom locations are not touched and with several
  targets the first one is used.
- **Limits per host** (`limits`): zones in `http{}` over `map $remote_addr $guaita_client_key`
  (IPv4 exact, IPv6 by `/64`) and `map $guaita_local $guaita_limit_key`, which leaves the key empty
  for loopback, private ranges and never-block addresses (with no key nginx does not count: the
  allowlist wins, as in the rules). It emits `limit_req ... burst=max(1, burst) nodelay`
  (nginx rejects `burst=0`, and without `nodelay` it only queues) and `limit_conn`, both with
  **429**; `limit_req_dry_run` measures without cutting.
- **A host accepts 10 MB of request body by default** (`DEFAULT_MAX_BODY_KIB`): nginx's own 1 MiB
  answers an ordinary upload with a 413 before the app ever sees it, and a proxy that rejects the
  body of a real app is not a default, it is a defect. `max_body_kib` overrides it per host, where
  `0` means the default and not "unlimited"; a custom location left at `0` emits nothing and
  inherits the host's, so raising the host is enough for a path that never asked for its own. The
  knob's ceiling is 10 GiB.
- **A limit can name the visitor too** (`limits.profile_*`): its own zones over
  `map "$guaita_local:$guaita_profile_id" $guaita_profile_limit_key`, so a house or a CGNAT behind
  one address gets a tight per-person rate while the per-IP one stays loose. The key is empty
  without a cookie — which only the core hands out, so it needs `inspect: on` — and for the local
  networks. `limit_req_status` and `limit_conn_status` go **once** per location (nginx takes them
  once), shared by both zones, and `dry_run` covers both.
- **País de origen por host** (`countries`: **una lista** de políticas, cada una con
  `mode: off|allow|block`, `list` y `action: block|challenge|drop`, máximo 8): lo decide nginx, sin WAF ni
  intérprete, y varias caben en el mismo host —bloquear una lista y retar otra a la vez—, que es el
  caso normal. Un `hosts.json` de antes de la lista trae un objeto y se lee como lista de uno. Cada
  política se numera `guaita_country_<host>_<política>_hit` / `_cut` y lleva **su propio** `if` y su
  propia exención de ACME; `geo $guaita_country` se emite **una vez** en `http{}` e incluye
  `/data/nginx/countries.map`, que el core escribe en el mismo apply con **solo los códigos que algún
  host habilitado nombra**, la unión de todas sus políticas; la tabla de rangos (`<data>/geo/countries.txt`, `<cidr>,<CC>`)
  la carga el operador desde Settings → Países (`POST /api/system/countries`, **solo admin**: el
  servidor hace un fetch a una URL ajena) o dejando el fichero a mano. No hay base de datos en la
  imagen: sin tabla no se aplica nada. `allow` **falla cerrado** (`default 1`, el código listado `0`)
  y `block` **falla abierto** (`default 0`, el listado `1`); el corte es un `if` con `403`, `418` o
  `444` (`drop`, que cierra la conexión sin respuesta)
  hacia `@guaita_challenge`, que necesita un proxy detrás, así que los hosts que responden con
  `return` y los gRPC caen a `403`. El desafío ACME queda **fuera siempre** (`map $request_uri
  $guaita_acme_path` + un `map` compuesto): un `if` de servidor corre en la fase rewrite de todas las
  locations y una lista que cubriera `.well-known` rompería cada renovación. `normalize_countries`
  pasa a mayúsculas al guardar **y en el render** (un host construido por código emitiría `ru 1;`
  contra un mapa `RU`). Las variables van numeradas (`$guaita_country_N_*`), porque el id de host
  lleva guiones.
- **ForwardAuth per host** (`forward_auth`): `auth_request` plus an internal location
  `/_guaita_forward_auth` (with `auth_request off` and no body) that asks the service and demands
  2xx; a 401 goes to `login_url` with `?rd=<original url>`. The ACME challenge carries
  `auth_request off`. User, email and groups travel to the backend as `X-Auth-Request-*`.
- **mTLS per host** (`client_tls`): the CA in PEM is written to `nginx/client-ca/<host_id>.pem`
  before `nginx -t`; `ssl_verify_client` is `on` (mandatory) or `optional`, and with `headers` the
  identity goes to the backend as `X-Client-Verify` / `X-Client-DN`. Requires TLS on.
- **Keep-alive hacia la app**: todo host que nginx proxya por su cuenta lleva bloque `upstream`
  (aunque tenga un solo destino) con `keepalive 32`, y `proxy_pass http://guaita_<id>`; el
  `map $http_upgrade $connection_upgrade` devuelve vacío —no `close`— cuando no hay `Upgrade`,
  que es lo que permite reutilizar la conexión (sin eso nginx abre una TCP por petición). Un
  destino con ruta (`http://app/base`) no puede ir a un `upstream` y conserva el `proxy_pass`
  directo; los hosts con inspección van al core y el pool es suyo.
- Custom locations (`locations`): `location ^~ <path>` (or `= <path>`) before `location /`, with
  their `proxy_pass` and WebSocket headers. They do not go through the core, so they are not
  inspected.
- Access lists: `allow`/`deny` in the `server{}` and `auth_basic` with
  `<conf_dir>/access/<host_id>.htpasswd`, which the core writes before `nginx -t`. With allowed IPs
  and users it emits `satisfy any`: an allowed IP does not type a password. The ACME challenge
  carries `auth_basic off; allow all;` because Let's Encrypt cannot authenticate, and hosts that
  answer with `return` (HTML, redirect, 404, 444) cut before the access phase: the list does not
  apply there.
- Bans: batched every 5–10 s, with a cap on reloads per minute.
- nginx version and modules are visible in the UI; all vhosts are preflighted before switching
  images.

## Core

- It listens on a **Unix socket**; the vhost arrives in `X-Host-Id` and is routed by that id, never
  by `Host`.
- The `Host` arriving from the socket **travels intact** to the upstream: nginx decides which one
  is sent (the client's or the internal one, depending on the `origin` setting) and the core does
  not replace it with the target's authority. Apps build absolute URLs, set cookie domains and
  compare `Origin` with `Host` during the WebSocket handshake. Only a request without `Host`
  (HTTP/1.0) falls back to the target's authority.
- The client IP comes from `X-Forwarded-For` only because the peer is the socket; the header is
  rebuilt for the app from the value nginx appended, so a client cannot smuggle a chain in (nor
  via `Forwarded`, which is dropped).
- Capture with a bounded `Tee`: the body is forwarded whole even if only N bytes are stored.
- In-memory store with a double cap (`max_flows`, `max_memory`); no bodies in SQLite.
- Optional inspection per host (`inspect: on/off`); off = nginx goes straight to the app.
- An `https://` upstream is spoken from the core with the system roots (name verification
  included); a WebSocket upgrade towards https requires inspection off, because the core's tunnel
  is plain TCP.
- Certificates in `/data/certs/<host_id>`: turning TLS on generates a self-signed one; `acme` adds
  HTTP-01 (the challenge is served from `/data/acme` in every vhost, before the upstream). Renewal
  runs every 6 h and issues when fewer than 30 days are left; the first pass at boot is immediate
  and disabled hosts are not retried, because without a vhost there is no challenge.

## Layer 4 (streams)

- **Streams** page: one listening port and `host:port` targets (TCP or UDP, several targets with
  round robin or least_conn, optional `PROXY protocol`). It lives in `/data/streams.json` and is
  served from a `stream{}` block in the **same** `nginx.conf`, so it goes through the same `-t` and
  the same reload; the apply's `server{}` count only looks at the `http{}` part.
- `stream`'s `access_log` needs its own `log_format` (http's `combined` does not exist there).
  Ports below 1024 and the panel/API/hosts/HTTPS ports are refused.
- They do not go through the core: no inspection, no rules, no bans, no flows. It is a byte proxy.

## Cloudflare tunnel (cloudflared)

- **`cloudflared` is the only third party allowed besides nginx**: Cloudflare's official binary
  (Apache-2.0, Go) with `linux-amd64`, `arm64`, `arm` and `armhf` builds (the last one covers
  arm/v7). It is allowed for what it solves, not as a door to other binaries.
- It is the way out when the router sits behind CGNAT or there is no port to expose: the connection
  is **outbound** (QUIC 7844, TCP 443 fallback) and needs neither a public IP nor port forwarding.
  The **service is proprietary and cannot be self-hosted**: the edge and the protocol belong to
  Cloudflare, so the core does not reimplement them. Custom hostnames need a domain hosted on
  Cloudflare.
- **The certificates in `/data/certs` do not take part**: the browser validates the edge
  certificate (the domain's Universal SSL; second-level subdomains need Advanced Certificate or
  Total TLS). The Cloudflare↔cloudflared leg is encrypted separately, whatever the zone's SSL mode
  is.
- The host's **`tunnel` flag** (`/data/hosts.json`) is what turns `force_https` off in the render
  (`https_only()`), because the redirect would come back to nginx (`ERR_TOO_MANY_REDIRECTS`). The
  rest of the host settings still apply; TLS and ACME are left for the LAN and the panel warns
  about it.
- With a tunnel, **the host's TLS and ACME are redundant**: the HTTP-01 challenge can traverse it,
  but it spends quota on a certificate nobody validates. They stay off except in origin HTTPS mode.
- With the tunnel active the render emits `set_real_ip_from <source>; real_ip_header
  CF-Connecting-IP;` in `http{}`, and **only** from that address: accepting it from anywhere would
  make the header forgeable. `source` defaults to `127.0.0.1` (cloudflared in the container); with
  cloudflared on the host it is Docker's gateway. Without this all traffic looks like 127.0.0.1:
  the loopback allowlist wins and neither rules, nor bans, nor the panel's IPs are real.
- HTTP(S), WebSocket and gRPC go through the tunnel; **not** Layer 4 (streams), which needs
  `cloudflared access` on every client. Cloudflare Access, if used, adds to the host's lists and
  cuts first.
- **The tunnel is locally managed with `cloudflared`**, not with a remote token:
  1. `cloudflared tunnel login` prints a URL in Networking; the core captures it and waits for the
     child to write `cert.pem` (looked up in `/etc/cloudflared`, `/root/.cloudflared`,
     `/home/nonroot/.cloudflared`, `$HOME/.cloudflared` and the managed directory), then copies it to
     `/data/cloudflared/cert.pem`.
  2. `cloudflared tunnel create <name>` runs with `--origincert` pointing at the managed certificate;
     its `<UUID>.json` credentials live in `/data/cloudflared` and `/data/tunnel.json` (0600) keeps the
     UUID, name and credential path. The API never returns credential contents.
  3. The core owns `/data/cloudflared/config.json` (valid YAML too), with the tunnel UUID, the
     credentials file and the ingress rules for every enabled host whose `tunnel` flag is on, pointing
     at `http://127.0.0.1:<GUAITA_HOSTS_PORT>`, plus the mandatory `http_status:404` catch-all.
- Saving, renaming, toggling or deleting a host that carries the `tunnel` flag regenerates that config,
  restarts the supervised child and runs `cloudflared tunnel route dns --overwrite-dns <UUID> <hostname>`
  for a newly published or renamed host. A DNS failure rolls the host change back.
- **The core starts and supervises `cloudflared`** when the tunnel is configured and enabled: retries
  with a growing wait (5 s → 60 s) and stops on disabling; failures show up in Networking with the
  last lines of the process. Bad credentials are **fatal** — the child stops instead of restarting
  every few seconds — while a missing `config.json` is reported and retried; `last_error` carries
  cloudflared's own line. The log belongs to the current run: it is cleared on every spawn.
- In the diagram, with an active tunnel **one Guaita frame** (one nginx, one config) carries two
  entry lanes: **Direct entry** (`:hosts_port · :https_port`, fed by the internet node) for hosts
  without `tunnel`, and **Tunnel entry** (`127.0.0.1:<hosts_port>`) fed by the **Cloudflare** node
  for the hosts with `tunnel`. Hosts are grouped by lane so each path is explicit, Tailscale enters
  the frame once (it reaches every host through the same nginx), and every tunnelled host still
  carries the `CF tunnel` badge. Without a tunnel the plain `Internet → nginx → hosts` card is kept;
  hovering the frame, an entry or a host highlights its route and shows its details in the tooltip.
- The tunnel is optional: without it Guaita works the same with port forwarding, LAN or Tailscale.

## Access

- **Access** page (main menu): users and lists. A user is name + password; the password is stored
  as an `$apr1$` hash (the one `auth_basic` validates, not argon2) and is never written in clear.
  Lists group users and carry allowed and denied IPs/networks.
- A host links whole lists and individual users in its **Access** tab; the union is what nginx asks
  for. Without users there is no `auth_basic`; the IP rule stays alive.
- `/data/access.json` is the truth; the panel never sees hashes in the list (name only). Deleting a
  user or a list clears the references in every host.

## Panel

- The **administration port is plain HTTP on purpose**: a badly configured TLS there locks the
  operator out of their own panel. To serve it over HTTPS, with ACME and even an access list, a
  normal host is created pointing at `http://127.0.0.1:<admin port>` with `inspect: off`; nginx
  would proxy to itself and the administration `listen` stays as a safety net.
- The panel is never blocked by bans (`if ($guaita_blocked)` only goes in hosts), and that same
  rule is what justifies the point above.
- The topology diagram shows the **public IP** on the internet node: it is the address clients
  point at. The router is not drawn (NAT is invisible to nginx). The core resolves it against
  `api.ipify.org` (fallbacks `ifconfig.me`, `icanhazip.com`), caches it for 10 min and exposes it in
  `/api/system/network`; `GUAITA_PUBLIC_IP` overrides it and accepts a name. It never blocks a
  request or the boot: if the probe fails, the node just lacks that line.
- **The UI kit (`/components`) is a development aid**: `nuxt.config.ts` registers that route only
  while `nuxt dev` runs (the one `./dev.sh` starts) and the sidebar filters it out of a build, so
  the image carries neither the route nor the page.
- `S*` components are **ported as-is** from TransMule (same GPL-3.0 code, same visual API and same
  classes). tron and sark themes first; `florida` is ours (PortWatch VI); RustGrid and Vervet are
  the flat pair (flat shell in `_flat.scss`, one entry per mode in the picker).
- **Vervet** (`vervet-light` / `vervet-dark`) is the brand palette: snow `#f8fafc` or night
  `#0f172a`, turquoise `#85ced1` for the brand, coral `#f43f5e` for the accent, slate neutrals.
  The light theme keeps the deep teal `#0f766e` as `--s-accent` because the pale turquoise on snow
  is 1.7:1 (it only shows there in the tints, the focus glow and the logo). `--s-text-inverse` is
  the ink that goes **on** an accent fill: white in the light theme (deep teal, coral `#e11d48`)
  and the deep slate in the dark one, where the fills are bright (`#85ced1` with `#0f172a` is
  10:1; white on it is 1.5:1 and unreadable). That is why the flat shell paints filled buttons
  with `var(--s-text-inverse)` and not `#fff`.
- **Vervet's second brand colour is coral** (`--s-coral`, `#e11d48` light / `#f43f5e` dark):
  turquoise alone read as a single-colour theme. It paints the charts' traffic line
  (`TrafficChart` and the monitoring series), the `.stat-bar` and icon of an accent card, the
  origins ranking bar and the on state of switches and checkboxes — **all from `_vervet.scss`**,
  never from the components: the ported `S*` CSS and the pages match the other palettes
  byte for byte, and a theme that wants the old look just does not declare `--s-coral`. The chart
  rules match by role (`.line:not([stroke])` for the stylesheet-driven one, `[stroke="var(--s-accent)"]`
  and `[style*="var(--s-accent)"]` for the ones that carry it as an attribute or inline), so a
  series in the semantic colours is never repainted.
- **Default theme: `rustgrid-light`**. A first visit has no stored preference and the panel opens in
  RustGrid's light palette; from then on `guaita-theme` in `localStorage` rules. `nuxt.config.ts`
  carries an inline script that sets `data-theme` before the first paint: without it the SPA starts
  with no `--s-*` variables and renders unstyled until it hydrates.
- **The logo follows the theme through its ink, not its eye**: `GuaitaLogo` paints the wordmark with
  `currentColor` (the theme's `--s-text`, checked in every theme) and the sclera stays white
  (`#fafafa`) in every theme, because it is an eye. On the light-ink themes the ring can blend into
  it and the `g` reads as a disc; tinting the sclera to fix that is worse — the eye goes dark on
  the light themes, which the user rejected.
- **A theme can bring its own artwork** through `--s-logo-*` (`ink`, `dot`, `sclera`, `iris`,
  `iris-inner`, `pupil`, `lid`, `lash`), each falling back to the old behaviour. Vervet uses them:
  turquoise wordmark, coral dot and iris (`#f43f5e` / `#fb7185`), slate lid and lash. The light
  mode paints the ink in the deep teal so it reads on the snow sidebar; the dark mode keeps the
  bright turquoise.
- No SSR: `nuxt generate`. API on the same origin, no CORS.
- **Every panel page links to its landing documentation**: `AppPageHeader` resolves the current
  route through `panel/utils/docs.ts` and renders a `Documentation` link to
  `https://jo3l.github.io/guaita/docs/panel.html#<section>` in a new tab. `site/docs/panel.html` is
  the page-by-page reference; keep its section ids in sync with `PANEL_SECTIONS` and keep the docs
  nav and footer links updated when a docs page is added.
- **A message is text, never markup**: `unplugin-vue-i18n` aborts the build with *Detected HTML in
  message* when a catalogue value looks like a tag — an address written as `http://localhost:<port>`
  is enough. Write `(menor que)`, `[puerto]` or the bare port; a placeholder is `{name}`.
- Forms with "add" in a modal, tables with actions, context menus.
- **A preference that is a switch or a select saves on change**, with no Save button: the write
  starts when the control moves, the control locks while it is in flight, and a failed write puts
  it back where the server has it and says why. Only the host form keeps an explicit Save.
- `SButton` renders `type="button"` by default (`nativeType`): inside a `<form>` pass
  `native-type="submit"` and let it fire `@submit.prevent`; with `@click` as well the submit runs
  twice and **Enter does not submit** because the form has no submit button.
- **The neutral button carries `s-btn--neutral`** (`default` and `secondary`): in tron, sark and
  florida the bevel is painted with the accent, so with the theme's outline the neutral one came
  out as a second primary — `_neon.scss` gives it its own rim and its own hover tone, with the
  same sweep, dots and lift as the rest. The flat themes (RustGrid, Vervet) keep the flat look and
  do not need it.
- **An icon with no label is a glyph, not a button**: `SButton` adds `s-btn--icon` on its own when
  there is an `icon` and no `label`/slot, and the theme drops the bevel, the fill and the animated
  hover for it — at 24 px the decoration is only noise. Row actions use it; no page passes a class.
- **vue-tsc**: inside a `v-for`, a component with attributes spread over several lines (or very long
  tags) loses the loop's scope and `nuxi typecheck` fails with "Cannot find name". If a row carries
  several controls, extract it into a child component and pass the element as a prop; the `v-for`
  is left with a short tag.
- **vue-tsc**: the `<script setup>` block goes **before** the `<template>`. With the script after
  it, `nuxi typecheck` generates `binding.value` over the refs and fails with "Property 'value'
  does not exist" on every template use.
- **STable** uses `table-layout: fixed` and `nowrap` cells: `minWidth` distributes nothing, give an
  explicit `width` (or percentage) per column; if a cell needs two lines, the child must set
  `white-space: normal` and its own truncation.

## Panel accounts

- The panel account is email + argon2id password; the second factor is TOTP and, optionally, a
  **passkey** (`webauthn-rs` 0.6, MPL-2.0). A passkey replaces password and code: possession of the
  device plus fingerprint, face or PIN. Password and TOTP remain the fallback.
- **The role decides what a session may do** (`## Roles`): `admin`, `operator` or `viewer`. The check
  is one gate in `handle()`, not per route, so a new endpoint cannot be written without a role.
- **A right password that only lacks the code is not a failure**: `/api/auth/login` answers **428**
  with `{"totp_required":true}` and the audit records `login.challenge`. A 401 there made the
  `login-bruteforce` rule (401/403/429 on `…/login`, and `/admin/…` matches) count every legitimate
  two-factor sign-in, so signing in twice banned the operator from his own panel through its HTTPS
  host.
- `/api/auth/status` carries **`totp_hint`** while anonymous (some enabled account uses a code), so
  the sign-in form offers the code field from the first paint: one screen, one submit. The hint says
  nothing about *which* account and, once authenticated, the session's own `totp_enabled` answers;
  the 428 challenge stays as the fallback for a client that ignores the hint.
- A passkey **is bound to the origin**: it requires HTTPS and a domain name, and an IP never works
  as an RP ID. Over `http://<ip>:8090` only the password gets you in; the same account has passkeys
  on `https://<name>` and nowhere else.
- The RP ID comes from the request's `Host` plus `X-Forwarded-Proto`, or from `GUAITA_PUBLIC_URL`
  when set (it pins the canonical origin). The browser checks that the RP ID is a suffix of the
  page's origin and here both come from the same `Host`, so a forged `Host` only produces an
  instance no browser uses.
- Ceremonies (challenge, account, expiry) live in memory for 5 minutes and are single-use, like
  sessions; the credential (public key and counter) goes to `auth.json` with the account.
- The session cookie is `HttpOnly`, `SameSite=Strict`, `Path=/` and carries `Secure` only when the
  request came over TLS (the administration port is plain on purpose).

## Monitoring

- The traffic log is JSON (`log_format guaita escape=json`, fields `ts`, `host`, `status`, `bytes`,
  `in`, `rt`, `ut`, `method`, `uri`, `ip`, `proto`, `tls`, `us`, `ua`, `qs`, `vid`, `ref`, `user`,
  `conn`): a path with spaces or quotes cannot shift the fields. `ua` (`$http_user_agent`), `qs`
  (`$args`), `ts` (`$msec`) and `vid` (`$cookie_guaita_vid`) are there because the rules that work
  without inspection read the same line, and a threshold is a window. `vid` is a claim until
  `Signer::verify` accepts it: an id this installation did not sign names nobody. The last fields
  feed Access logs and the IP inspector (`ref` = `$http_referer`, `user` = `$remote_user`, `conn` =
  `$connection`, which matches the same request in the error log). Lines in the old format
  (`host status bytes`) still count in the totals, but they carry no address or time, so the rules
  ignore them and they do not enter the recent request ring.
- The panel is **not** logged: the administration `server` carries `access_log off`. A page that
  refreshes itself cannot chart itself.
- `stats.rs` folds the log into **dense minutes**: a minute without traffic is a `0`, never a
  straight line between the previous sample and the next, and the series ends at the current minute.
  The "tops" (paths and IPs) are 60 minutes and 20 keys per minute and host, and they travel **in
  `stats.json`** with the minutes: a restart leaves the ranking and the origins map where they were.
  User agents and referrers ride in the same minute map but are `#[serde(skip)]`: they are rebuilt
  from the log and do not double the file on disk.
- Latencies use fixed buckets (1 ms … 10 s): `p50`/`p95` are the bucket's upper bound (approximate)
  and the maximum is measured. Upstream time is added when nginx retries.
- Connections: nginx publishes `stub_status` on `nginx/status.sock` (Unix, no port, only the core
  can open it) and the core reads it every 5 s; on failure the last sample is kept and the page
  marks it as stale. That `location` does not count as a vhost in the apply's `server{}` count.
- `/api/stats/history` feeds the dashboard; `/api/stats/monitor?hours=&host=` the **Monitoring**
  page (per-minute series, refresh every 5 s, pause, host filter that affects every panel). Besides
  traffic: exact codes, HTTP protocol, TLS, bytes received, discarded connections
  (`accepts - handled`) and upstream outcome (request served, error returned by the backend,
  502/504 without a response).
- **Recent requests ring** (`stats.rs`): the tailer also keeps the last 5000 complete requests in
  memory (`RECENT_MAX`, capped at ~4 MiB of strings, each field clipped). It is rebuilt from the
  tail of the traffic log on boot when a snapshot exists; it is not written to `stats.json`. Its
  `/api/stats/requests` endpoint filters by host, IP exact or fragment (an explicit IP overrides
  muting), status exact or `Nxx` class, method, path fragment, free-text search, agent, protocol,
  TLS, upstream outcome and min/max request time; sorts by `ts`/`rt`/`bytes`/`status`; pages; and
  with `after=<id>` returns the live tail oldest first. `/api/stats/ip/{ip}` builds the IP
  inspector profile from the same ring.
- **Network guards** (`net.rs`, **Networking** page): `network.json` carries `never_block`
  (addresses/CIDR never banned, filtered or limited; access lists still apply), `trusted_proxies`
  (`set_real_ip_from` + recursive `X-Forwarded-For` when no tunnel is active; `/0` refused),
  `hidden_addresses` (extra gateways treated as strangers) and `gateway_as_lan` (old behaviour).
  The core reads default-route gateways from `/proc/net/route` and `/proc/net/ipv6_route`; a
  gateway that hides visitors is treated as a stranger in `is_allowlisted`, `geo $guaita_local`
  and the rules engine, and the dashboard warns (and the topology diagram badges the entrance)
  when recent traffic comes from one. `never_block` composes into `guaita_blocked_eff`,
  `guaita_profile_blocked_eff`, `guaita_challenged_eff` and country cuts in nginx and exempts
  `is_allowlisted` in the core. Guard changes re-apply nginx and roll back on failure.
- **Layer 4 security** (`streams.rs`/`nginx.rs`): each stream accepts `allow`/`deny` CIDR lists,
  `limit_conn` (IPv6 by /64, via a stream-local client-key map) and country policies. The
  `stream{}` block defines `geo $guaita_stream_blocked` including `bans.map`, `geo
  $guaita_stream_country` including `countries.map` and per-stream `map` targets: because nginx
  stream has no `if`, a matching connection is routed to a local dead-end unix server that sends
  no data and closes. Static access rules use nginx `allow`/`deny`; limits use
  `limit_conn_zone`/`limit_conn`. Streams still do not pass through the core.
- **ACME DNS-01 and accounts**: hosts have `acme_challenge` (`http` default or `dns`),
  `acme_staging` (Let's Encrypt staging directory with its own account file) and `dns_account`
  (empty = manual). Wildcards (`*.name` in hostname or aliases) require `dns`; validation rejects
  them with `http`. Manual DNS-01 creates the order, shows `_acme-challenge.<domain>` TXT values
  (POST `/api/hosts/{id}/acme`), checks propagation over DNS-over-HTTPS (`cloudflare-dns.com`,
  fallback `dns.google`) and finalizes on POST `/api/hosts/{id}/acme/dns/check`. Background
  issuance and renewal skip manual DNS hosts (the certificate tab drives them). DNS provider
  accounts live in `/data/dns.json` (0600; GET/PUT `/api/dns`, admin write, tokens never
  returned) for Cloudflare, deSEC, DuckDNS and Porkbun; `issue` creates the TXT records, waits for
  propagation and removes them. The ACME account cache is per directory
  (`account.json` + hash-named staging file). Settings → DNS accounts manages them; the host TLS
  tab selects challenge, staging and account.
- **ASN rules and blocked ASNs**: rules gain `when.asn` (AS number or `|`-separated list) and
  `when.asn_class` (`hosting`/`other`), resolved from the geo database in the request path and
  the traffic-log tailer. Hosts carry `blocked_asns` (numbers, max 128): inspected hosts cut
  with 403; hosts without inspection get a 24 h system ban (`rule_id` `asn-block`) placed from
  the log since nginx cannot filter by ASN. The Ban tab edits both.
- **Blocked ASNs and IP database**: see Geolocation above.
- **Active upstream probes** (`probes.rs`): a TCP/unix check every 30 s to each enabled host's
  first target and each enabled stream's first target; two failures out of the last three mark
  it down and a good window recovers it. State is exposed as `probe` on GET `/api/hosts` and
  GET `/api/streams` (and `/api/health/probes`); the panel tags rows "not answering"; down
  targets raise `service_down` notifications through the watchdog (announce once, forget when
  gone). Probes never touch nginx or block a request.
- **Daily configuration backup** (`backup.rs`): copies every top-level `/data/*.json` except
  `stats.json` and `ban-history.json` into `/data/backups/<UTC timestamp>/` (0700 dirs, 0600
  files), first run 30 s after boot and then every 24 h, keeping the newest 7. Settings →
  Storage shows count and newest; `/api/system/storage` returns `backups`.
- **Blocklist presets and CIDR bans**: `lists.rs` presets include Spamhaus DROP v4/v6 (plain or
  JSON lines `{"cidr": …}`), FireHOL level 1, blocklist.de, Emerging Threats compromised, Tor,
  IPsum, CINS and AbuseIPDB; all still added disabled + dry-run. Ban targets are canonical:
  IPv6 addresses become `/64` and CIDR prefixes are accepted. Community lists reject prefixes
  wider than `/8` (v4) or `/16` (v6), local/loopback/link-local/CGNAT/multicast/reserved ranges,
  and report an error when nothing usable remains. Bans are indexed by prefix in `RuleStore`
  (`ban_for`), written to `bans.map` (nginx `geo` accepts CIDR), nft sets (`flags interval,
  timeout`) and the feed (nft interval sets, ipset `hash:net`, RouterOS address-list, JSON).
  `never_block` and hidden gateways also apply to IPv6 limits by `/64`
  (`map $remote_addr $guaita_client_key` in `http{}` and `stream{}`).
- **Running `cargo` tests**: use `docker exec -e PATH=… -e CARGO_HOME=… -e RUSTUP_HOME=… -w /src
  guaita-dev-guaita-1 cargo test`; the dev container mounts `/src` and the data volume.
- **Muted IPs** (`muted.rs`, `/data/muted.json`, up to 20 entries): canonical CIDRs (`/32` or
  `/128` for a single address; IPv4-mapped IPv6 collapses to IPv4; host bits set are rejected with
  the canonical suggestion). `GET/POST /api/muted`, `DELETE /api/muted/{id}` (writes are
  operator/admin and audited). The list hides matching traffic from Access logs, the IP inspector
  (`muted`/`muted_by`) and the busiest-IP ranking (`monitor_with`), never from the minute series or
  path ranking: those aggregates have no per-IP contribution, so muting is a view filter where it
  can be honoured. **Settings → Muted IPs** manages it; Access logs and Error logs have a "Show
  muted" switch.
- **Error logs** (`error_logs.rs`): the same 2 s tailer pattern reads `nginx-error.log` into a ring
  of the last 2000 entries (seeded from the last 1 MiB on boot, continuations appended to the
  previous entry). Each line gets a masked signature (IPs, URLs, quoted strings, UUIDs, hex,
  durations and numbers replaced; `open() … failed (errno: reason)`, rate-limit zone and buffered
  body keep their stable shape) without regex look-arounds — the `regex` crate has none.
  `/api/error-logs` returns lines with filters (level, host, client IP, search, signature, muted)
  and `/api/error-logs/problems` groups them by `(level, signature)` with count, first/last seen,
  hosts, clients, sample and URL. The panel page has Problems and Lines tabs, shared filters and a
  line detail dialog.
- **Geolocation** (`geoip.rs`): DB-IP Lite **country and ASN** databases, downloaded by the core
  into `/data/geoip` (`.tmp` + rename, memory-mapped) with no account or key; the updater checks
  every 12 h and refreshes when the files are older than 7 days, trying the current month and
  falling back to the previous one (`GUAITA_DBIP_DOWNLOAD` is not needed; base URL is the free
  DB-IP endpoint). Attribution is mandatory: **IP Geolocation by DB-IP** (CC BY 4.0) is shown in
  Settings → Geolocation and the docs. The country database carries country and continent;
  coordinates come from embedded country centres (`assets/geo/country_centers.csv`, Natural Earth).
  There is no city-level database in the image (the City lite file is ~60 MB compressed). With
  the databases loaded the core resolves inside `Stats` (`lookup`, no network per request):
  requests carry `country_code`, `country`, `continent`, `lat`, `lon`, `asn`, `asn_org`; Access
  logs filters accept `country`, `asn` (with or without `AS`) and `asn_org`; `HostMinute` keeps
  capped `countries`/`asns` maps and `/api/stats/monitor` returns `top_countries`, `top_asns`
  plus `geo_enabled`. `useGeo` asks `/api/system/geoip/lookup`, so no visitor IP ever leaves the
  installation and there is no browser fallback. **Settings → Geolocation** (GET/PUT
  `/api/system/geoip`, POST `/api/system/geoip/update`) shows status and forces a refresh; no key
  is stored (`/data/geoip.json` no longer exists).
  **ASN classification** (`asn.rs`, embedded `assets/asn/hosting_asns.csv`, MIT bad-asn-list,
  ~24 KiB, no file in `/data`): each ASN is `hosting` or `other` (unclassified, not residential);
  `GeoData.asn_class` and request entries carry it, Access logs filters by `asn_class`, HostMinute
  keeps `asn_classes`, `/api/stats/monitor` returns `traffic_origin` (requests with ASN, hosting,
  other) and `top_asns` entries carry `class`; Settings → Geolocation shows the list size.
  Spamhaus ASN-DROP is not ported: Guaita has no ASN-DROP snapshot, so there is no `drop` category.
  Private/loopback addresses are never geolocated. Tests use tiny test fixtures in
  `core/tests/fixtures/` (not in the image).
- **Panel pages**: `/access-logs` (filters, sort, paging, 2 s live tail using `after`, request
  dialog) and `/error-logs` (Problems/Lines tabs); both link the shared `IpInspectorContent`
  body (profile, geo card via `useGeo`, mute/unmute and ban/unban through `/api/muted` and
  `/api/bans`; `IpInspector.vue` is the dialog wrapper). **Monitoring** is three subsections in
  the sidebar and in `MonitorTabs.vue`: `/monitoring` (Analytics: per-minute series, top paths,
  top IPs, user agents, referrers and the Geolocation card over the range), `/monitoring/map`
  (Map: `MapCanvas.vue` draws the existing Natural Earth silhouette with pan/zoom/clustering,
  markers or heatmap, filters, location details, top IPs and an optional live mode with feed,
  server beacon and route pulses to the public IP's location; phone layout fills the screen with
  edge action pills, bottom detail sheet and drawers for controls/live) and
  `/monitoring/traffic-flow` (three-column ribbon diagram over `foldCells`/`summarize`, presets,
  column pickers, pins, Show Other, Waves, breakdown table, latest requests and Access logs link;
  phone uses two-column pair tabs). **IP inspector** is its own main-menu section at
  `/ip-inspector?ip=…` (alias `/ip`) with a search form, recent searches, range 1/6/24 h,
  optional Shodan InternetDB lookup (button only; the address leaves the panel when asked) and a
  link from the `IpDetails` hover card; `nav` keys `nav.ipInspector`, `nav.monitorMap`,
  `nav.monitorAnalytics`, `nav.monitorTrafficFlow`, `nav.accessLogs` and `nav.errorLogs`;
  `panel/utils/docs.ts` maps every route to its landing section; Settings has a `geolocation`
  tab.
- Everything is stored **per host and per minute**; a minute's total is the sum of its hosts. An
  invented `Host:` does not grow the snapshot: past 64 hosts in the minute, the rest goes to the
  `*` bucket (the panel labels it "others").
- **The busiest paths ranking is per host**: each row is a `(host, method + path)` pair and carries
  its host, so the same path on two hosts is two rows, not one merged number. `/api/stats/monitor`
  returns `top_paths` as `{ host, name, count }`.
- **Map and Traffic flow read the recent request ring, not the minute aggregates**:
  `GET /api/stats/map?hours=&host=` returns per-IP aggregates (`requests`, bytes, errors, status
  codes, hosts, top paths, last request, optional core `geo`) over the window with muted
  addresses hidden, capped at 500 addresses; `GET /api/stats/traffic-flow?hours=&host=` returns
  `(ip, host, status class)` cells with hits (capped at 6000), both from the 5000-request ring
  and resolving `hours` clamped to 1..24. `GET /api/stats/ip/{ip}` validates the address and
  accepts `hours` (clamped 1..24) through `TrafficStats::ip_profile_with_hours`, which filters the
  profile by timestamp; the panel's `useGeo` resolves every address through the core
  (`/api/system/geoip/lookup`) and caches it locally, so the Map and Traffic flow work from the
  server databases alone. The old `OriginsMap.vue`/`types/origins.ts` were removed with the
  Analytics map card.
- **Geo cache and `IpDetails`**: lookups go to the core with the local databases, cached in
  `localStorage` as `guaita-geo-v5`, so each IP is asked once. The entry keeps the whole answer
  (country, continent, coordinates, ASN, organisation and network class) plus an `at` timestamp;
  private addresses are marked LAN without asking anyone. A settled entry is never asked again;
  a failure is retried after 10 minutes, so a flaky network leaves the IP blank without hammering
  the core. Every IP that is **client traffic** goes through `IpDetails`: the flag before the
  address and a card on hover with the located data, a copy button and the **Inspect IP** link to
  `/ip-inspector?ip=…`, teleported to the body and positioned fixed because the panel clips its
  own overflow, drawn to the left of the address when the right edge would leave the viewport. It
  is used in the Map and Analytics (Busiest IPs), the dashboard, the Inspector, IP inspector,
  Firewall (bans and rule hits), the action simulator and Activity. It is **not** used for host
  addresses — upstream targets, the Tailscale CGNAT list, the public IP on the diagram — because
  those are known machines, not visitors, and geolocating them says nothing. The lookup is
  **lazy**: it starts when the card is opened, so a table with hundreds of banned IPs asks for
  nothing until one is looked at; pages that already resolve for the map or the flags show the
  flag at once. Fixed-width IP columns carry room for the flag (150 px) because `table-layout:
  fixed` would clip the last digits.
- The panel background is not a flat colour: `AmbientBackground.vue` (mounted in `app.vue`) paints
  **two** large blurred blobs (`filter: blur(26vmin) opacity(0.4)`) —one warm at the bottom left
  with the accent, one cool at the top right with the info— and **a grain layer** (fractal SVG noise
  tiled at 500 px, desaturated, `mix-blend-mode: overlay`) inside the same `fixed` layer at
  `z-index: 0`.
- Each blob's colour is `color-mix(in srgb, var(--s-accent) 55%, var(--s-bg))`: mixed with the theme
  background it comes out light over the dark ones and deep over the light ones, without a single
  hand-written tone. Every theme works on its own.
- The grain stays **behind the content**: panels and cards cover it and it is only visible in the
  background. It is not raised to a high `z-index`: over cards and text it dirties the interface. It
  is tuned with `--s-grain-opacity` (0.26 by default).
- **Nothing animates**: the blobs are static, so the `blur` is rasterised once.
- `.app` (layout) and `.auth` (login) are **transparent** on purpose: any opaque block on top of the
  ambient layer covers it. The base colour comes from `body`.
- **Sidebar and topbar share radius (12 px) and gap (8 px)**: `--sidebar-w` is 8 + 252 + 8 = 268 px
  (collapsed 72 = 8 + 56 + 8) and the topbar carries `margin: 8px 8px 0 0`, so the sidebar's right
  edge and the topbar's left edge sit at the same distance. Both have their own background
  (`--s-bg-sidebar`, `--s-bg-topbar`) and the same border at 55 %.
- **The shell is one screen tall and only `.content` scrolls**: `.main` is `height: 100dvh;
  overflow: clip; overflow-clip-margin: 24px` and `.content` (`flex: 1; min-height: 0;
  overflow-y: auto`) is the only scrolling container. `hidden` closes the shell too, but it clips
  at the box edge and the floating bar's 16 px shadow fell exactly on it: a straight cut in the
  8 px gap. The margin lets the shadow paint there while nothing escapes. That way the topbar is
  painted once and **never moves**. With
  `position: sticky` the bar jumped its 8 px gap when scrolling started, and with `top: 8px` the
  content showed through the gap and had to be covered. Since the scroll is no longer the window's,
  the layout resets `.content` to 0 on route change (`watch` on `route.fullPath`), or the new page
  would open at the previous scroll offset.
- `html, body` use `overflow-x: clip`, **not** `hidden`: `hidden` turns them into scroll containers
  and any inner `position: sticky` is measured against them.

## Actions (rules)

- The engine lives in `core/src/rules.rs`: attribute rules (evaluated when the request arrives),
  behaviour rules (evaluated when the response arrives and counted over a window per visitor when
  the request presents a valid cookie, per address otherwise) and DOM
  rules (they rewrite the response body).
- Built-in rules are seeded into `/data/rules.json`: common exploits, login brute force
  (3 failures / 30 min → 1 h, with escalation), a 404 storm from directory scanning (20 in
  10 min → 1 h ban, with escalation) and known scanners in `dry_run`. They can be edited and
  disabled; built-ins cannot be deleted. The set covers probing for secrets (3 × 404 on a probe
  path), command execution and file wrappers, 401/403 outside the login, malformed requests,
  429 flood, 444 the vhost itself refuses, write flood and library/empty User-Agents — always
  written as engine conditions, never as a translation of a log-line regex.
  `write-flood`, `scraper-agents`, `scanner-agents` and `4xx-flood` ship in `dry_run`: they can catch
  an editor or a monitor, and a regex cannot exclude `/admin` (this engine has no lookarounds).
- **The path and the query are matched once percent-decoded** (`decoded_uri`, applied in
  `check_request` and in the log phase): `%252e%252e` arrives as `%2e%2e` — the shape the traversal
  pattern knows — instead of sliding past every pattern written in raw form. Decoding happens once
  per request and not once per rule; `+` is never rewritten.
  `Conditions.method` takes one method or a `|`-separated list (`TRACE|TRACK|DEBUG|CONNECT`), since
  methods are exact tokens and a regex there is one typo away from matching more than intended; the
  panel's select shows a stored value it does not offer rather than a blank field.
- **A rule cannot say "path OR query"**: the engine ANDs every non-empty condition, so two
  conditions on one rule is a bug, not a narrowing. `exploits-traversal` and `exploits-ssrf` are two
  rules for that reason.
- `previous_conditions` returns **every** past factory value of a builtin, not the last one: an
  installation that skips a release still adopts the current conditions, and a rule somebody tuned
  stays untouched.
- **Rules travel as packs**, not as rows of `rules.json`: `GET /api/rules/export` writes
  `{format:"guaita-rules", version, rules}`, and `POST /api/rules/import` reads it. A pack carries
  **definitions**: the importer regenerates the id, drops `host_id` and `builtin`, binds nothing to a
  host and never walks on a builtin; a name that already exists is skipped unless `?replace=1`, which
  rewrites the definition in place and leaves each host's `enabled`/`dry_run` alone. The export leaves
  the builtins out by default (`?builtins=1` for reading the whole set) so a transfer is not a wall of
  names that already ship with the product.
- A builtin introduced by an update is **bound** to the hosts that carry every builtin the rules
  file already had (they never curated the list); a host with a hand-picked list is left alone and
  the rule is offered in its Actions tab. Without this an existing installation would never see it.
- **`auth_basic` (the Access lists) is answered by nginx before the proxy**: a failed basic-auth
  never reaches the core, so response rules never see it. The traffic log still records it as a
  `401` with no upstream (`upstream_status` empty); `rules_from_log` resolves the host's Access
  list and passes `access_auth` to `observe_log`, so `login-bruteforce` counts those failures with
  `when.access_auth` **on any path**, wherever nginx shows the prompt. The rule's path regex stays
  for the app's own `401/403/429` login responses. Response rules still only see what the app
  returns through the core, and only on hosts with `inspect: on`.
- A rule's name and description are data, not i18n: they are not translated in the panel and are
  written in the language of whoever creates them. Built-ins are product text and are written in
  **English**; `BUILTIN_REV` makes existing installations adopt the new text on boot.
- **Which actions need inspection**: `Ban` and `Log` are decided after the response, so they run from nginx's traffic log and work on **every** host; `Block`, `Status`, `Redirect` and `Dom` have to cut (or shape) the response, so they only exist on hosts with `inspect: on` (`ActionKind::needs_inspection`). The panel presents this boolean as two inspection modes — **Fast** (`inspect: false`: nginx direct plus the traffic log; statistics, banning and logging, and nothing that cuts or shapes the response) and **Advanced** (`inspect: true`: the core in the path for flows, the Inspector and every action). The visitor cookie is handed out on the first response of an inspected host and, on a Fast host, when the challenge is served (`challenge_gate`, where the core is already in the path for every proxy host). The rule editor and the host's Actions tab carry the mode each action needs; the API and `hosts.json` keep the boolean.
- **What a ban does is a per-host ladder** (`Host.ban_steps`: three steps, each `challenge` or
  `ip`, default `challenge`, `challenge`, `ip`; a `profile` step saved by an older release
  deserializes as `challenge`). The rule only decides *when* a ban is earned and how long it lasts
  (`ttl_s`, `escalate`, `max_per_day`); the host's **Ban** tab decides *what* each strike gets,
  and a rule never names an address or a visitor by itself. `RuleStore` keeps a `HostBanPolicy` per
  host, synced from `HostStore` at boot and on every host save, rollback and delete. A home NAT or
  a carrier CGNAT (`100.64.0.0/10`) puts many people behind one address, so the visitor has its own
  identity: the signed first-party cookie `guaita_vid` (`profile.rs`:
  `v2.<id 32 hex>.<id tag 16 hex>.<binding tag 16 hex>`, key in `/data/profile.key`, 0600,
  generated on boot). Both tags are HMAC-SHA256 with that key: the id tag proves this installation
  issued the id, and the binding tag signs the id together with the client (canonical address +
  User-Agent, which never travel in the cookie). A copied cookie — another machine or another
  address — does not verify (`Check::Copied`): it names nobody, is reissued, and the core logs it
  and records a `vid:copied` flow on inspected hosts. The cookie is issued on an inspected host's
  first response and by `challenge_gate` on every host. The window counter and the recurrence
  count follow the **visitor** when the request presents a valid cookie, and the **address**
  otherwise, so a client that drops cookies still climbs the ladder to the IP step. A `challenge`
  step with a valid cookie marks that visitor alone (`challenges_vid.map`, keyed by
  `$guaita_profile_id`); without one it marks the address (`challenge.map`); nginx answers 418 for
  both, in the same `-t` and reload as `bans.map`. A `challenge` step needs a proxy host that is
  not gRPC (elsewhere it acts as an IP ban); a step never silently does nothing. A brand-new cookie
  never names anybody: an id minted on the request itself does not name the visitor.
- **The log is the source for the status rules**: `observe_log` counts them for every host — it is
  the only place where nginx's own `401` of the Access lists appears, and nginx is the one that
  knows the status — and evaluates the ban/log attribute rules of hosts without inspection. On an
  inspected host those already ran in `check_request`, so counting them again would double every
  hit. With the traffic log switched off, the request path counts instead (`observe_response`):
  the counters never have two sources at once.
- `App::watch_traffic_log` hangs the rules on the log tailer (2 s); `HostStore::route_for` resolves
  the `$host` of the line to a host id (an invented name belongs to the default host). A ban placed
  from the log reaches nginx through the same 5 s `bans_loop`, so it cuts ~7 s later.
- `dry_run` per rule; the allowlist (loopback and private ranges) always wins; bans live in
  `/data/bans.json` with escalating TTL and a daily cap.
- The Actions page is a **library**. A global rule (empty `host_id`) does nothing until the host
  links it: the host's Actions tab edits its `bindings` (in `/data/rules.json`), with its own
  parameters but without being able to change the action type. New hosts inherit the built-in
  rules as active links; a host with an empty list was already configured by hand. The host's
  **Ban** tab is the three-step ladder (`ban_steps` in `/data/hosts.json`) that says what a ban
  does on each strike; it is saved with the host form, not per rule.
- **DOM** rules (`ActionKind::Dom`) look for a regex (`find`) in the response body and replace it
  (`replace`, `$1` supported). They only apply to text responses (`text/*`,
  `application/xhtml+xml`, javascript), uncompressed and with a 1 MiB cap (8 MiB maximum); if the
  body exceeds it, it is forwarded untouched. A DOM rule's `status` is a response filter, not the
  ban/log response phase. The rewrite happens in the core, so the host needs `inspect: on`.
- **The simulator reads the log too**: the last lines of the traffic log (2 MiB window, `ts` in
  place of the core's clock) become flows, so a rule can be tried on hosts without inspection and
  on nginx's own responses; the core's flows are only the fallback when the log has nothing usable.
  The allowlist is applied: an IP that can never be banned is never offered as an offender.
- **A builtin whose conditions change** (not just its text) is upgraded in place by
  `previous_conditions`: a stored copy that still carries the old factory value was never edited,
  and one somebody tuned is left alone. `BUILTIN_REV` only refreshes name and description.
- The rule editor has two steps: first **what it does** (block, respond, redirect, ban, log or
  rewrite the DOM) and then **when**, with the conditions visible and combined with AND. They are
  not exclusive types: "a given User-Agent and status 200 → rewrite the DOM" is built in the same
  form. Every option is offered in step 1, with no "more types" menus. Statuses only appear where
  the engine reads them: ban/log (response phase, counted per visitor or address) and DOM (which responses get
  rewritten); block, respond and redirect do not accept a response rule. In DOM the path is
  `when.path` and either a path or a query is required: it limits which responses are rewritten
  (`.*` for all).
- The simulator tests a rule against recent flows without touching counters or bans.

## Bans

- Layers: core (always), nginx (`geo $guaita_blocked` + `/data/nginx/bans.map`, flushed in batches
  every 5 s with a cap of 8 reloads/min and `nginx -t` before the `rename`), an nftables set on this
  host, Cloudflare Lists at the edge, and the **ban feed** for other firewalls.
- **A visitor challenge uses the same pipeline, not the same file**: `challenges_vid.map` (keyed by
  `$guaita_profile_id`, the id nginx extracts from the signed cookie; the core checks the tags)
  goes in that same `-t` and reload as `bans.map` and `challenge.map`. Neither the kernel, nor
  Cloudflare, nor the feed knows what to do with a cookie.
- The `if ($guaita_blocked) { return 403; }` goes in every host `server{}`.
- **The host that serves the panel itself** (`Host::serves_panel`: every target is
  `http://127.0.0.1:<admin port>`) is the documented way to put the panel behind TLS, so a ban must
  never cut it **for the local networks**: the render combines `geo $guaita_local` with the ban map
  into `$guaita_panel_blocked`, and the core applies the same predicate with `is_allowlisted`. An
  internet address that got itself banned is refused there like anywhere else — the old blanket
  exemption left the sign-in open to whoever was blocked.
- Cloudflare Lists replaces the whole list (`PUT …/items`): no item ids to keep, nothing to drift.
  Only public addresses, one write per minute at most (`dirty` flag + watchdog), and a `429` keeps
  the change pending instead of hammering.
- Community lists are the inbound side (`lists.rs`): **disabled and dry run when added**, tagged
  `community:<source>` once enforced, lifted as a group, and a manual ban is never overwritten. Ranges
  are skipped (a network address blocks nobody); private addresses never become a ban.
- The nftables sink only touches TCP to the public HTTP ports and only public addresses; the
  administration port is never filtered and `iif "lo" return` keeps the core and cloudflared talking
  to nginx. It **refuses to turn on** when the tunnel is active or a host is published through it:
  there the client's address is the proxy's, and blocking it blocks everybody.
- `dry_run` per rule and global; evidence per block (rule, score, 5 requests).
- **A ban outlives itself in `ban-history.json`** (last 500, 30 days): `bans.json` is live state, so
  a ban that expires or is lifted disappears from it, and the Firewall page could not answer "what
  blocked that address yesterday". Automatic and manual bans land in the history; a community
  import does not (it arrives in thousands and the decision is the list's). `GET /api/bans/history`.
- `stats.json` and `ban-history.json` answer to **Settings → Storage → History on disk**
  (`LogPrefs.history`, on by default). Off stops the writes **and deletes the files**, at boot too,
  because the switch exists for small disks; `bans.json` is never deleted by it.
- The allowlist always wins. A manual ban cancels the automatic one.
- Bounded retries; never infinite blocking loops.

## Ban feed

- `/feed` is read-only and authenticated with its **own token** (`feed.json`, 0600, last four shown):
  the panel password is not handed to a router. Formats: text, `ipset` (atomic `swap`), `nft`
  (add/flush table) and json; every entry carries its expiry, and the feed sends `ETag` +
  `Last-Modified` so a device that polls every minute costs a `304`.
- Addressing a source: the `X-Real-IP`/`X-Forwarded-For` only from the configured proxy, the direct
  address otherwise; a private source is never banned.

## Notifications

- Channels are HTTP POSTs: webhook (JSON + `X-Guaita-Signature: sha256=<hmac>` over the exact body),
  ntfy, Telegram. `notify.json` 0600, URL and secret never returned.
- Events: `ban`, `cert`, `tunnel`, `nginx`, `disk`, `test`. The watchdog announces a condition when it
  appears and forgets it when it clears — never one message per minute.

## Roles

- `admin` does everything, including accounts and every token (`/api/users` even to read).
- `operator` runs the server (hosts, streams, rules, bans, kernel, edge sinks) but cannot write
  `/api/feed`, `/api/notify`, `/api/cloudflare` or `/api/lists`, nor create accounts.
- `viewer` reads everything except accounts.

## Git

- **No `git add`/`commit`/`push` without the user's explicit authorization.** Confirm before every
  operation, even when the changes are approved.

## Documents

- `docs/REPORT.md` — analysis, architecture and decisions.
- `docs/adr/` — decisions with the discarded alternatives.
- `docs/plans/` — implementation plans.
- `docs/brand/` — the wordmark: `guaita-logo-vervet.svg` is the default the README shows (turquoise
  ink, coral eye; the light sclera and the dark lids read on GitHub's light and dark themes alike,
  so there is no `<picture>` switch); `guaita-logo-light.svg` and `guaita-logo-dark.svg` are the
  neutral variants, flat (no drop shadow) with the ink in GitHub's text colour (`#1f2328` /
  `#e6edf3`); `guaita-logo.html` is the same artwork as a preview.
- `research/` — reference clones (gitignored, never touched).
- `site/docs/panel.html` — the panel, page by page; its anchors match `panel/utils/docs.ts`.
- `site/docs/` — the landing wiki (overview, getting started, panel pages, hosts, TLS, rules, bans,
  streams, API): static HTML, no build step.
- `site/docs/cloudflare.html` — the Cloudflare Tunnel guide in the wiki: sign-in, tunnel creation,
  publishing hosts, what Guaita handles, verification, troubleshooting and the files under `/data`.
- **When `AGENTS.md` cannot be written**, append the intended edit (section, exact old text, exact
  new text) to `MISSING_AGENTS.md` in the repository root instead of losing it. Once the user grants
  permission, apply everything staged there to `AGENTS.md`, verify it landed, and leave
  `MISSING_AGENTS.md` empty. `MISSING_AGENTS.md` is gitignored: it is a staging file, not
  documentation.
