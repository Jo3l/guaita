# Deployment

The production image ships only what is needed: **nginx** (1.29, from the official repository) on
the data path, the **core** in Rust and the **panel** already compiled to static files. Node is
only used at build time; at runtime there is no Node, no Python, no certbot and no s6.

```
docker/Dockerfile      → multi-stage: panel (node) → core (rust) → runtime (nginx)
docker/entrypoint.sh   → starts the core, waits for its config, launches nginx
docker/nginx.emergency.conf → minimal template if the core never manages to write the config
```

## Architectures

The image is published multi-architecture from GitHub Actions (`linux/amd64`, `linux/arm64`,
`linux/arm/v7`). Nothing has to be compiled by hand: Docker picks the variant that applies.

| Machine CPU | Platform pulled |
|---|---|
| x86_64 (server, mini PC) | `linux/amd64` |
| Raspberry Pi 4/5, arm64 | `linux/arm64` |
| **32-bit RouterOS (ARMv7)** | **`linux/arm/v7`** |

The bases are Debian (`rust:1-slim-bookworm` and `nginx:1.29-bookworm`) and they publish `arm/v7`,
so the core binary is ordinary glibc: no musl and no cross toolchain. The core's native
dependencies are all Rust (`rustls`, `ring`, `brotli`, `flate2` with miniz), so there are no
cross-compilation surprises.

nginx itself is compiled from source in the build stage (`--build-arg NGINX_VERSION=1.30.8`, the
patched stable release) on top of that base: the Docker Hub library image lags behind and the 1.29
branch still carries open advisories. The module set is fixed in `docker/Dockerfile`; `arm/v7` is
built natively under QEMU like the rest.

### Checking the architecture in RouterOS

```
/system resource print
```

- `architecture-name: arm` → **32-bit**, use the `arm/v7` variant (the same tag works: the
  manifest decides).
- `architecture-name: arm64` → 64-bit.
- `architecture-name: x86_64` → server.

### RouterOS: the requirements that actually matter

- `container` package installed and enabled (RouterOS 7.4 or later). The device must support it;
  MIPSBE models won't do.
- **Storage**: the image takes ~200 MB on disk and `/data` grows with certificates, history and
  logs. Reserve 1 GB and mount `/data` on the disk, not on tmpfs.
- **Memory**: the runtime at rest is ~40 MB (nginx + core). On 128 MB RAM machines it's tight;
  with 256 MB it fits, but don't put other containers on it as well.
- **Network**: RouterOS doesn't give *host networking*. A `veth` is created on a bridge with its
  own IP and the router's firewall does `dst-nat` of 80/443 to the container. The panel (8090) is
  left for the LAN only.
- The container needs no privileges or devices.

```
/interface/veth/add name=veth-guaita address=172.20.0.2/24 gateway=172.20.0.1
/interface/bridge/port/add bridge=bridge-lan interface=veth-guaita
/container/add remote-image=ghcr.io/jo3l/guaita:latest interface=veth-guaita \
    root-dir=guaita/rootfs mounts=guaita-data
/ip/firewall/nat/add chain=dstnat protocol=tcp dst-port=80,443 action=dst-nat to-addresses=172.20.0.2
```

### Throughput on a weak CPU

A container on a router has no NIC of its own: every byte crosses a `veth` — the CPU copies it twice
— and on a TLS host it is encrypted and decrypted there as well. The ports are not the limit, and
neither is the switch fabric between them: the CPU is, once it has to look at the bytes.

Measured on a L009UiGS-2HaxD (2× Cortex-A53 at 800 MHz, 512 MB) with Guaita as a container, a client
on the same gigabit LAN and a 31 MB file — the same file in every row:

| Path | Throughput |
| --- | --- |
| nginx serving a static file — no TLS, no proxy | 482 Mbps |
| Host with TLS, one connection, HTTP/1.1 | 134–142 Mbps |
| Host with TLS, one connection, HTTP/2 | 83–95 Mbps |
| Host with TLS, six connections in parallel | 126 Mbps in total |
| Upload through a TLS host | 173 Mbps |
| The same download with Guaita out of the path | LAN speed |

The gap is the CPU, in three shapes:

- **TLS is the expensive half.** It is paid per connection, on one core, in both directions; the
  handshake alone costs about 11 ms. A host with a certificate lands an order of magnitude below a
  plain static file.
- **HTTP/2 is slower than HTTP/1.1 here** — 83–95 against 134–142 Mbps on a single connection, and
  six parallel HTTP/2 connections only reached 126 Mbps between them. Multiplexing and header
  compression are bookkeeping an 800 MHz core cannot afford for the same bytes. On a two-core unit,
  `http2` off in the host is worth trying.
- **More connections do not scale it.** Two slow cores, and TLS pins each connection to one of them:
  the aggregate flattens at about the figure of a single connection.

With `inspect: on` the body also crosses the core, so these figures are the optimistic end. They come
from `curl` against a real installation, not from the harness in `docs/bench/` (that one measures a
server; the two are not comparable).

Extrapolated, not measured: a four-core Cortex-A72 at 1.4 GHz (RB5009UG+S+IN) should land around
600–700 Mbps per connection, and there the gigabit port rather than the CPU would cap the
aggregate. If a host has to carry a gigabit under TLS, run Guaita beside the application and leave
the router forwarding ports; the router is the right place for the panel, a handful of home
services and low-traffic sites.

## Environment variables

| Variable | Image default | What for |
|---|---|---|
| `GUAITA_ADMIN_PORT` | `8090` | Panel and API (HTTP, on purpose) |
| `GUAITA_HOSTS_PORT` | `80` | HTTP vhosts (and ACME challenges) |
| `GUAITA_HTTPS_PORT` | `443` | HTTPS vhosts |
| `GUAITA_DATA_DIR` | `/data` | Complete state (mount a volume) |
| `GUAITA_PANEL_DIR` | `/usr/share/guaita/panel` | Static panel |
| `GUAITA_API_ADDR` | `127.0.0.1:3080` | Core's internal API |
| `GUAITA_ACME_DIRECTORY` | Let's Encrypt production | Switch to staging or to Pebble |
| `GUAITA_ACME_CA` | empty | Extra root for ACME (Pebble, own CA) |
| `GUAITA_PUBLIC_URL` | empty | Base for the email links |
| `GUAITA_TUNNEL` | `/data/tunnel.json` | Cloudflare Tunnel preferences and token (mode 0600) |
| `GUAITA_CLOUDFLARED` | `cloudflared` | Tunnel binary; the core supervises it when a token is saved |
| `GUAITA_PUBLIC_IP` | empty | Public address shown in the diagram; empty = detect it against an external service (accepts a host name) |
| `GUAITA_MAXMIND_DOWNLOAD` | MaxMind's GeoLite2 endpoint | Overrides the download base (mirror/tests); the license key is appended as a query parameter and never logged |
| `RUST_LOG` | `guaita=info,info` | Log level |

The public ports are also changed at runtime from **Networking** (they are stored in
`/data/network.json` and take precedence over the environment, which is only the initial value).

## /data

```
/data
├── hosts.json      vhosts
├── rules.json      action rules and per-host bindings
├── access.json     users and access lists
├── streams.json    TCP/UDP proxies
├── network.json    public ports and interfaces
├── auth.json       panel account (argon2)
├── bans.json       active bans and their strike counters
├── stats.json      per-minute traffic, per host (and the last hour's busiest)
├── muted.json      addresses and networks hidden from the detailed traffic views (up to 20)
├── geoip.json      optional MaxMind license key for GeoLite2 (mode 0600)
├── geoip/          optional GeoLite2-City.mmdb and GeoLite2-ASN.mmdb (downloaded, not baked in)
├── ban-history.json the bans that already happened, expired or not
├── certs/<id>/     fullchain.pem + privkey.pem
├── acme/           ACME account and http-01 challenges
├── nginx/          generated nginx.conf, bans.map, profiles.map, access htpasswd
├── history/        versions of each host
└── logs/           nginx-access.log, nginx-error.log, stream-access.log
```

None of this is edited by hand: the core is the only writer of `nginx/`.

**What survives a restart**: `stats.json` carries the 24 h of minutes *and* the busiest paths and
addresses of the last hour, so Monitoring, the dashboard and the origins map come back exactly
where they were, and `ban-history.json` carries the bans already served or lifted (the last 500,
30 days) with the rule that placed them, which is what the Firewall page shows under *Ban
history*. The recent request ring and the parsed error log live in memory
only (the error log ring is seeded from the tail of `nginx-error.log` on boot), so they come back
from the files without growing `stats.json`. Both files answer to **Settings → Storage → History on disk** (on by default): turning it
off stops the writes and deletes what was there, for a disk you cannot spare. The traffic series is
still rebuilt from `nginx-traffic.log` on the next boot only while that log keeps the lines; the
ranking and the ban log are gone.

`hosts.json` and `logging.json` are written atomically; a corrupt `stats.json` is dropped and the
core starts with an empty series instead of refusing to boot.

## Updating

```
docker pull ghcr.io/jo3l/guaita:latest
# recreate the container with the same /data
```

The panel tells you when this is worth doing: it asks the registry the image comes from (GHCR) for
its tag list, and when the newest **version tag** is above the running one it shows a sticky notice
with the command above. It never updates anything itself — replacing the image needs the Docker
daemon, which lives outside this container, and handing the panel the socket would make it root on
the host. Three notes on how it behaves:

- The answer is cached for six hours in the core, and the notice is shown **once per release and
  browser** (`localStorage`): a sticky banner on every reload is noise, and the next version brings
  it back on its own.
- It compares against the *published tags*, not the repository: `main` may carry a version whose
  image is still building, and running a pinned older tag on purpose is a decision, not a mistake.
  `latest`, `main` and the `sha-…` tags are ignored because they move.
- `GET /api/system/update` returns `{ current, image, latest, error, checked_s, notes_url }`;
  `latest` is `null` when you are up to date. `GUAITA_IMAGE` and `GUAITA_GHCR` point the check at a
  fork or a mirror, which is also how the dev container is tested against a stand-in.

State lives in `/data`; the nginx config is regenerated on start. If the render doesn't pass
`nginx -t`, the container does not bring nginx up with a broken config: the panel's minimal
template stays so you can get in and fix it.

## Panel over HTTPS

The administration port is plaintext **on purpose**: an expired certificate there would lock the
operator out of their own panel. To serve it with TLS, ACME and even an access list, a normal host
is created pointing at `http://127.0.0.1:<GUAITA_ADMIN_PORT>` with **inspection off**; nginx would
proxy to itself and the emergency listener stays as a safety net. That host is recognised as the
panel's own (`Host::serves_panel`) and **a ban never cuts it for the local networks**: the LAN must
always be able to get back in. An internet address that got itself banned is cut there like anywhere
else, so the exemption is not a hole — the sign-in keeps its own attempt limiter and argon2 besides.

## Sign-in

The panel account is email + password (argon2id) with a TOTP code on top, and **the code can be
dropped for thirty days on a browser you trust**: the sign-in form carries *Remember this device*
(unchecked by default). It appears only where there is a code to skip, and what it stores is a
cookie — `guaita_device`, `HttpOnly`, `SameSite=Strict`, `Secure` over TLS — whose token
`/data/auth.json` keeps only as a SHA-256, so a copy of that file signs nobody in.

A remembered browser still needs the password: the code is the second factor, the cookie replaces
it, not the first one. The devices are listed and revoked in **Settings → Account**, with their
last use and expiry; changing the password (including through the recovery link), turning the code
off or disabling the account forgets all of them. Expiry is fixed at thirty days from the first
sign-in: the code comes back and the browser is remembered again if you tick the box.

The form hides the code field while the cookie is valid (`device_trusted` in `/api/auth/status`),
and the 428 challenge brings it back if the cookie was revoked or expired in the meantime.

A passkey goes further — password *and* code replaced by the device — and needs HTTPS with a
domain name, never an IP. Both can coexist: password + code stays as the way back in.

## The inspector

**Inspector** (formerly *Flows*) reads the traffic the core captured for one host, the way a
browser's developer tools do. Pick a host, then a visitor; the list is Chrome's Network panel —
method, name, status, type, size and time — with a filter per resource type (`Doc`, `CSS`, `JS`,
`Img`, `Font`, `Media`, `Fetch`, `WS`, `Other`) and a text filter on the path. Assets are ordinary
requests here: a page and its CSS, JS and images are all rows, and the type chips are what separates
them.

The detail pane carries the same tabs as that panel:

| Tab | What it shows |
|---|---|
| **Headers** | request URL, method, status and MIME type, remote address, total time, then the response and request headers |
| **Payload** | the query string, key by key, and the request body (decoded when it was compressed) |
| **Preview** | HTML rendered in a sandbox **without scripts**; images and SVGs drawn as they are; JS, CSS and JSON re-indented and coloured; any other binary body says so |
| **Response** | the raw body, with its encoding, truncation and decode errors |
| **Timing** | total time, request and response bytes, how much of the body is held in memory |

Next to the host selector there is the **inspection switch**. It is the host's own `inspect` flag:
it saves on change, locks while the write is in flight and goes back where the server has it if the
write fails. With inspection **off** nginx goes straight to the app, so nothing is captured for that
host, the page says so, and the rules that need the response (`Block`, `Status`, `Redirect`, `Dom`)
do not run. Turning it on is what fills this page.

## Logs, per host

Every host has its own **Logs** tab, and it opens on the **error log**: a host page is opened
because something is wrong. The second view is the access log, filtered to that host.

The access log now starts with the vhost, so a line belongs to exactly one host (`$host`, the name
the client asked for, before any redirect); `/data/logs/nginx-access.log` therefore looks like
`app.ejemplo.com 203.0.113.7 - - [13/Dec/2026:15:00:00 +0000] "GET / HTTP/1.1" 200 512 0.003 "-" "curl"`.
Lines written before this change have no vhost and only show in the whole-server view.

An error line is attributed through its `host: "<name>"` tail. The ones that name no host — a reload
failure, an error at startup — belong to no host on purpose: they stay in the whole-server log
(`/logs`, also linked from the Streams page for the layer-4 log) so they are never mistaken for one
host's problem.

`GET /api/logs?file=access|error&host=<name>` is the endpoint behind the tab; without `host` it
returns the file whole, which is what the old global page does.

## Cloudflare Tunnel

When the router sits behind CGNAT or there is no port to open, the core supervises `cloudflared`
with the token of a **remotely-managed** tunnel (Networking → Cloudflare Tunnel). The panel takes
the token by itself **or any command Cloudflare shows** — `cloudflared.exe service install …`,
`brew … service install …`, `sudo cloudflared service install …`, `cloudflared tunnel run --token …`,
the apt/yum snippets and `docker run … --token …` — because it looks for the value that **decodes as
a token** in whatever was pasted; only that is stored. The tunnel **id** is refused with a message
saying it is the id and not the token, and an incomplete token says it was copied in pieces.

Three steps, all of them needed:

1. **Cloudflare** → Zero Trust → Networks → Tunnels: create the tunnel, copy the token (it starts
   with `eyJ`), and add a **Public Hostname** whose service is `http://localhost:<GUAITA_HOSTS_PORT>`
   (80 by default) — cloudflared runs inside the container, so `localhost` is nginx.
2. **Guaita** → Networking → Cloudflare Tunnel: paste the token and enable. The child starts on
   save; failures show cloudflared's own line and a rejected token stops the retries instead of
   looping.
3. **Guaita** → Hosts: the public name must exist as a host, with **Published through Cloudflare
   Tunnel** on. That flag drops `force_https` (otherwise the redirect comes back into nginx) and
   turns the host's TLS and ACME off, because the browser validates Cloudflare's certificate.

The `CF-Connecting-IP` header is trusted only from the tunnel's own source (127.0.0.1 when
cloudflared runs in the container), so rules, bans and the panel keep seeing real addresses.

## Rules

**Actions** is the rule library: nothing runs until a host links it from its own *Actions* tab, so
the same rule can be tuned per host. The ones that ship cover the common attacks on a web server:

| Rule | What it catches | Ships |
| --- | --- | --- |
| Exploits · files and sensitive paths | `.git`, `.env`, `.ssh`, `.htaccess`, backups, database panels, `@fs/`, `boaform`, `eval-stdin.php`, `pearcmd.php` | blocking (404) |
| Exploits · SQL injection in the query | `union select`, `concat(`, `information_schema`, `sleep(`, `benchmark(` | blocking (403) |
| Exploits · code injection and LFI | XSS, `javascript:`, `onerror=`, `<?php`, `GLOBALS`, `_REQUEST`, `base64_decode(` | blocking (403) |
| Exploits · path traversal | `../` in any spelling, `%2e%2e`, and `%252e%252e` once decoded | blocking (403) |
| Exploits · SSRF and file include | a parameter whose value is a URL or a system path | blocking (403) |
| Exploits · command execution and file wrappers | `php://`, `expect://`, `;cat /etc/passwd`, `\|sh`, `$(…)`, `${jndi:`, `auto_append_file=` | blocking (403) |
| Dangerous HTTP methods | TRACE, TRACK, DEBUG, CONNECT | blocking (405) |
| Probing for secrets and backups | 3 × 404 on a name only a probe asks for (10 min) | banning |
| Login brute force | 3 × 401/403/429 on a login path (30 min) | banning |
| Authentication failures outside the login | 20 × 401/403 anywhere (30 min) | banning |
| Directory scanning (404 storm) | 20 × 404 (10 min) | banning |
| Malformed or refused requests | 15 × 400 or 405 (10 min) | banning |
| Rate limit insisted on | 5 × 429 (10 min) — the host's `limits` are the first layer | banning |
| Refused by the vhost (444) | 3 × 444 (10 min): paths the site itself drops | banning |
| Write flood | 50 × POST answered with 200/201/204/302/400/422/500 (10 min) | **dry run** |
| Mixed 4xx flood | 60 × any of 400/401/403/404/405/429/444 (10 min): a scanner that spreads out | **dry run** |
| Known scanners | User-Agent of nikto, nuclei, sqlmap, w3af, havij, appscan… | **dry run** |
| Libraries and empty user agents | curl, wget, python-requests, Go-http-client, no UA… | **dry run** |

The four in **dry run** count and show in *Activity* without cutting: the write flood can ban an
editor working a CMS (the engine cannot exclude `/admin` from a regex), the mixed 4xx flood looks
exactly like an API answering 401 to an expired token in a poll, and the User-Agent ones match your
own monitors until you give them a name. Turn the simulation off once the hits look right.

The path and the query are matched **once percent-decoded**, so a payload encoded twice
(`%252e%252e`) is seen as `%2e%2e` — the shape the traversal pattern already knows — instead of
sliding past every pattern written in raw form. Every pattern is written for this engine, which
sees the request and the response status rather than a log line.

Banning and logging work on **every** host because they read nginx's traffic log; blocking,
answering, redirecting and rewriting need the core in the path (`inspect: on`).

### What a ban does: the host's three-step ladder

A home router or a mobile carrier puts many people behind one address (CGNAT is `100.64.0.0/10`),
so banning an address for one person cuts everybody else in the house or the neighbourhood.
Rules only decide **when** a ban is earned; the host's **Ban** tab decides **what** the punishment
is, step by strike:

| Step | What it does | Notes |
|---|---|---|
| **Challenge** | Asks the address for the proof-of-work challenge instead of cutting it | Needs a proxy host that is not gRPC; elsewhere it acts as an IP ban |
| **Visitor (cookie)** | Bans the signed first-party cookie (`guaita_vid`) | Needs `inspect: on` to hand out the cookie; a client with no cookie gets the challenge instead (or the IP ban where there is no challenge) |
| **IP address** | Bans the address at the edge (`bans.json`, `nginx/bans.map`, `geo $guaita_blocked`) | The hard option: it cuts everyone behind a shared NAT |

A host carries three steps — first offence, second, third and later — and each is one of the
three above. The panel offers three presets: *Challenge → visitor → IP* (the default, what new
hosts start with), *IP from the start* (what earlier releases did) and *Challenge only*, and any
combination is allowed. Each rule's own TTL, daily cap and escalation still decide how long a ban
lasts; the ladder only decides the kind of punishment.

How recurrence is counted:

- When the ladder includes a visitor step and the request presents a valid cookie, the window
  counter and the strike count follow the **visitor**, so the whole NAT does not share the
  threshold.
- Otherwise they follow the **address**. A client that throws cookies away still climbs the ladder
  and reaches the IP step instead of resetting its count.
- A visitor step with no cookie falls back to the challenge (or the IP ban if the host cannot
  serve one); a challenge step on a host that cannot serve it becomes an IP ban. A step never
  silently does nothing.

What to know before turning the visitor step on:

- A profile ban **needs `inspect: on`**: the core issues the cookie on the first response of the
  host and reads it on every request; nginx alone cannot verify the signature. The panel warns in
  the Ban tab when inspection is off.
- The first offence only hands the cookie out; the next one can be banned. A client that throws
  cookies away is never named, which is why the ladder should end in an address step when it must
  stop a bot.
- The cookie is per hostname: the same person on two hosts is two different visitors.
- **A visitor ban never leaves the process.** The kernel set (nftables), Cloudflare Lists and the
  ban feed take addresses; a profile ban is enforced by this core and by its nginx map only. The
  Firewall page shows them in *Bans by visitor*, with the addresses the visitor was seen from and
  a lift button.
- `profiles.json` (next to `bans.json`) is live state: it is not deleted when *History on disk* is
  turned off, exactly like `bans.json`.
- The key that signs the cookie is `/data/profile.key` (0600, generated on first boot). Losing it
  invalidates the cookies already handed out: they simply stop naming anyone, which breaks no
  request.

### The challenge (instead of a ban)

The challenge is what a **Challenge** step asks for; it is also where a **Visitor** step falls
back when the client presents no cookie (banning the freshly minted id would be theatre, because
a client that drops cookies drops that one too), and when an old profile-scope-style rule has no
identity to name. The address is challenged instead:

1. The core marks the address in memory (`challenge.map` in nginx, same batch and reload as the
   bans).
2. Every request from that address gets `418` from nginx, which the `error_page` turns into a
   named location that proxies **to the core** with `X-Guaita-Challenge: 1`. There is no second hop
   for the rest of the site: the core is already the proxy.
3. The core answers a small page that computes a SHA-256 with three leading zero nibbles in
   JavaScript (~a few thousand hashes, well under a second). A script that only fires requests does
   not run it.
4. The solution comes back as a form post; the core verifies it, sets `guaita_pass` (HMAC over the
   address, 30 minutes) and redirects with `303` to exactly the path and query that was asked for.
5. With the pass, the same requests go through to the upstream while the address stays challenged.

What to know:

- It only exists on hosts in **proxy** mode: a host that answers with `return` has nothing to hand
  over, and a gRPC service has no browser to solve anything. A challenge step there acts as an IP
  ban.
- State is in memory on purpose: a challenge lasts ten minutes and a restart clears it.
- A wrong or expired solution serves the page again. It is never a ban, never a strike.
- **Firewall → Challenges in progress** lists what is being asked and can lift an address.

**Known limit:** while the address is challenged, every request from it takes the named location
until the pass is presented — that is the cost of not banning the whole NAT, and it only lasts as
long as the challenge does.

**Export and import** (top of the Actions page) carry your own rules as a JSON pack:
`{"format":"guaita-rules", "version":1, "rules":[…]}`. Only the rules somebody made here travel —
the builtins ship with the product — and importing never binds anything to a host, never touches a
builtin, and regenerates the ids. A name that already exists is skipped (the panel offers *Update the
ones that already exist*, which rewrites the definition in place and leaves each host's on/off
decision alone). `GET /api/rules/export?builtins=1` writes the whole set, for reading.

The probe, flood, malformed-request, 444, 429 and user-agent conditions are written for this
engine, which sees the request and the response status instead of a log line.

## Limits per address and per visitor

A host can cap the request rate and the simultaneous connections, and it can do it twice:

| Field | Counted by | Use |
|---|---|---|
| `rps`, `burst`, `connections` | client address | the machine: a scraper, a broken client, a loop |
| `profile_rps`, `profile_burst`, `profile_connections` | visitor cookie | the person: one browser inside a house or a CGNAT |

The reason for the second pair is the same one behind the visitor step of the ban ladder: a home router puts a family
behind one address and a carrier-grade NAT (`100.64.0.0/10`) puts a neighbourhood there. A per-IP
rate has to be loose enough for all of them; a per-visitor rate can be tight.

What to know:

- Both use separate zones (`guaita_rl_<host>` / `guaita_prl_<host>`), so raising one never loosens
  the other. Both answer **429**.
- The per-visitor key is the `guaita_vid` cookie, which the **core** hands out: it needs
  `inspect: on`. Without inspection there is no cookie and nothing is counted — the panel says so in
  the form.
- An empty key is not counted by nginx at all, and the key is empty for two cases: a request with no
  cookie yet, and loopback and private ranges. The allowlist wins here exactly as it does for the
  rules.
- `dry_run` covers both pairs: it is "measure, do not cut", and it means the same for every zone in
  that host.
- A 429 from either zone lands in the traffic log with the visitor cookie, so the *429 flood* rule
  can use the visitor step on the host's **Ban** tab.

## Reachability by country

A site with an audience in one country can cut the rest of the world without a WAF and without an
interpreter in the request path. It takes two pieces: a **table of ranges** you load, and a
**per-host decision** that nginx resolves itself (`geo` + `map` + one `if`).

The **Countries** card in the host's **Ban** tab is a **list of policies**, up to eight, and each
one decides on its own. That is what makes "block Russia, challenge Italy" a single host: block one list and ask the
other for the proof of work, and the first cut wins for the address that matches both.

| Field | Values | Meaning |
|---|---|---|
| Who may come in | Everyone / Only these countries / Everyone except these | `off`, `allow`, `block` |
| ISO codes | `ES, FR, PT` | upper-cased, two letters only, 250 maximum per policy |
| For the rest | 403 and done / Proof-of-work challenge | what an address caught by this policy gets |

**Add policy** gives you another row; the list is saved with the host's Save, and a row left on
*Everyone* with no codes is dropped. Policies are applied in order, inside the same `server{}` and
before the access list, so an address that matches two of them gets the first answer.

An **allow-list fails closed**, so combining it with a block or a challenge in the same host means
every address outside the allow-list is refused before the other policy is looked at. Allowed, and
the panel warns when you build it.

`allow` **fails closed** and `block` **fails open**: an address the table does not cover is outside an
allow-list and inside a block-list. That is the honest reading of both, and it is why an incomplete
table is dangerous for `allow`.

The table itself lives in **Settings → Countries**: paste a URL (`https://…`) and the core downloads
it (an address the server fetches for you — the button is admin-only), or drop the file at
`/data/geo/countries.txt` by hand. Format: one `1.2.3.0/24,ES` per line (a space works too), `#`
comments, IPv4 and IPv6, unparsable lines skipped. The product ships no copy: the ranges come from
the RIRs and you pick whose copy to trust. **No table means no enforcement** — the panel says so, and
the status line lists any code a host asks for that the table does not carry (under `allow` those are
walls nobody can pass).

What to know:

- The download is capped at 64 MiB and the core keeps only the codes an enabled host names, writing
  `/data/nginx/countries.map` inside the usual render → `nginx -t` → reload.
- **The ACME challenge is never gated** — a certificate authority validates from wherever it likes,
  so an allow-list that covered it would break every renewal.
- **The challenge needs a proxy to hand the request to.** Hosts that answer with `return` (HTML,
  redirect, 404, 444) and gRPC hosts get the 403 instead. It also needs a real browser: a bot that
  does not run JavaScript never passes.
- A country rule is an edge decision, not evidence: it does not ban, does not reach the sinks and
  does not appear in the Firewall page. The traffic log still records the request.
- Change the codes and the map is rewritten in the same apply, so a reload is the only delay.

## Community lists (incoming)

**Firewall → Community lists** imports addresses other people already know are bad. It is the one
place where a stranger's opinion becomes a ban here, so it is **off by default and a dry run by
default**.

- **Add a source**: the three presets (IPsum, CINS Army, AbuseIPDB) or any URL that returns one
  address per line. A source starts **disabled and in dry run**: *Fetch* downloads it, applies the
  parser and reports `found / parsed / banned / skipped`, with a sample of what it found. Nothing is
  banned.
- **Switch to ban** and turn it on: from then on every refresh creates bans tagged
  `community:<source>` for `ttl_hours`, and **Lift list bans** removes exactly those — a manual ban or
  a rule's ban is never touched, and an address already banned by a rule is skipped.
- **Threshold**: for scored lists (IPsum's second column) and AbuseIPDB's confidence, only entries at
  or above it are considered. AbuseIPDB needs an API key, stored in `/data/lists.json` (0600) and
  never returned.
- **Ranges are skipped**: `1.2.3.0/24` is not an address; banning the network address would block
  nobody. Ranges belong at the router, via the ban feed.
- **Bounds**: 8 MB per response, 10 000 entries, 25 s timeout, one automatic refresh every six hours
  (plus *Fetch the enabled* on demand). Private addresses never enter a ban.

Everything is audited (`lists.save`, `lists.refresh`, `lists.clear`).

## Roles

Three roles, from most to least power:

| Role | Can |
| --- | --- |
| `admin` | everything, including accounts and the tokens other systems authenticate with |
| `operator` | hosts, streams, rules, bans, kernel sink, builds and reloads — not accounts, feed/notification/Cloudflare/list tokens |
| `viewer` | read everything except accounts |

An operator opening *Firewall* sees the token cards and their state (never the secrets) and the
switches are refused with *only an administrator can change this*. Accounts are administrator-only
even to read, because the list is a list of who gets in.

### When the card says the kernel will not take the rules

`GET /api/firewall` carries `unavailable: { kind, detail }` and the card names the cause instead of
the symptom. They are different problems:

| `kind` | `nft` says | What it means |
| --- | --- | --- |
| `missing` | `No such file or directory` | the image has no `nft` binary — every published image does |
| `permission` | `Operation not permitted (you must be root)` | the container needs `cap_add: [NET_ADMIN]` and must run as root |
| `kernel` | `cache initialization failed: Invalid argument` | `nft` runs and the kernel refuses netfilter **in this namespace**: a **RouterOS container** (expected — RouterOS gives containers no netfilter access), a user namespace (rootless Docker, Podman, `userns-remap`), a kernel built without `nf_tables`, or a non-standard runtime (gVisor, some WSL kernels) |
| `error` | anything else | the raw line is in `detail` |

`kernel` is the one that needs facts from the host, not another capability:

```
uname -r
docker info --format '{{.SecurityOptions}}'          # name=userns means user namespaces are in play
docker inspect -f '{{.HostConfig.CapAdd}} {{.HostConfig.SecurityOpt}}' guaita
docker exec guaita sh -c 'id; nft list tables'       # the same line the panel shows
```

If `SecurityOptions` mentions `userns`, or the runtime is rootless, that container cannot write
netfilter rules at all: use the ban feed at the router or Cloudflare Lists for the edge. If the
kernel has no `nf_tables` (`grep nf_tables /proc/modules` is empty and modules cannot be loaded),
the same applies. Nothing in Guaita should be changed for either.

On RouterOS none of that applies, because `/container` does not hand netfilter to the workload at
all: the `kernel` error is the expected answer there, and the router's own firewall is the right
place to ban. Guaita still enforces bans itself, one layer up — see below.

### Which layer blocks what

Banning is layered, and the layers do not cover the same traffic. Worth knowing before deciding that
one of them is "enough":

| Layer | Needs | Covers | Leaves out |
| --- | --- | --- | --- |
| nginx (`if ($guaita_blocked)`) | nothing, always on | every **HTTP host** Guaita serves, with a 403 before the request reaches the app | CPU is already spent on the connection; **TCP/UDP streams** are not checked |
| Kernel sink (`nft`) | `NET_ADMIN`, a host kernel with `nf_tables` | every public port, before nginx, with expiry in the set | impossible inside a RouterOS container |
| Cloudflare Lists | a proxied site + a token | the CF edge, so the flood never reaches the server | only the sites behind Cloudflare |
| Ban feed | a consumer | whatever the consumer does with it: `ipset`, `nft`, or RouterOS `/ip firewall address-list` with a `timeout` | nothing happens by itself; somebody has to pull it |

So on a RouterOS host: HTTP hosts are still blocked by nginx, the feed is how the router bans the
address (the router's list is the layer that covers streams and floods), and Cloudflare Lists covers
whatever sits behind Cloudflare. A `stream` host is the one case where Guaita alone protects nothing —
the kernel sink is out of reach there, so the router or a Cloudflare rule has to do it.

## Cloudflare Lists

When the site sits behind Cloudflare, the client's address never reaches this host: the block has to
happen at the edge. **Firewall → Cloudflare Lists** keeps a custom IP list in step with the bans.

1. Create an API token with **Account → Account Filter Lists → Edit**, and an IP list in
   *Manage Account → Configurations → Lists*. Note the account id and the list id (32 hex
   characters each; both appear in the dashboard URL of the list).
2. Paste account id, list id and token in the panel. Guaita fetches the list once: a wrong token, a
   wrong id or a `hostname` list is refused there instead of on the first ban. The list name is kept
   to show the expression.
3. Add a WAF rule with **Block**: `ip.src in $guaita_banned` (use the name the panel shows).
4. Turn the switch on. From then on a ban marks the list dirty and the watchdog pushes it **at most
   once a minute**, so a burst of bans costs one write.

What is uploaded: public addresses only, with `guaita: <reason> (<n> min left)` as the comment, up to
1000 items. Cloudflare processes bulk writes asynchronously and answers `429` while one is in flight;
Guaita keeps the change pending and retries on the next tick instead of hammering the API. The token
is stored in `/data/cloudflare.json` (0600), never returned, and **Forget token** wipes it.

## Kernel bans (nftables)

**Firewall → Kernel bans** turns the same bans into an nftables set, so a blocked address is dropped
before nginx reads the request and the entry expires on its own (every element carries the ban's
`timeout`). It is off by default and it is the only feature that needs privileges:

```yaml
services:
  guaita:
    cap_add: [NET_ADMIN]      # the kernel sink writes the host's ruleset
```

The image already ships `nft`; without `NET_ADMIN` the panel says so and the switch stays disabled.
What it enforces, and what it never does:

- TCP to the **public HTTP ports only** (`GUAITA_HOSTS_PORT`, `GUAITA_HTTPS_PORT`). The
  administration port is never filtered, so a rule cannot lock the operator out.
- **Public addresses only** enter the set. A private one (the LAN, the operator) is skipped even
  when it is banned at the edge.
- Loopback is exempt (`iif "lo" return`), so the core and cloudflared keep talking to nginx.
- **Refused when a proxy is in front**: with the tunnel on (or a host published through it) every
  request arrives from the proxy, so a kernel ban would cut the proxy — that is, everyone. The panel
  returns 409 with the reason instead of doing something irreversible.
- **Empty the set** is the panic button: the kernel forgets every ban at once, whatever the expiry
  says. Turning the sink off empties it too.

The table is `inet guaita` (sets `banned4`/`banned6`, chain `input` at priority -10) and it is
rebuilt on start, so a reboot puts back what the edge already has.

## Ban feed

**Firewall** (formerly *Blocked IPs*) publishes the bans it holds so another device can enforce them:
a router, a pfSense box, another Linux host. The feed is read-only and has its own credential —
issue the token in **Firewall → Ban feed** (`POST /api/feed`), the panel shows it once, keeps a hint,
and revoking it cuts the feed at once. The token opens `/api/bans/feed` and nothing else, and it can
travel as `?token=…` or as `Authorization: Bearer …`.

```
GET /api/bans/feed?token=…                one address per line (the shape of Spamhaus DROP)
GET /api/bans/feed?token=…&format=ipset   add <set> <ip> timeout <s>, for `ipset restore -exist`
GET /api/bans/feed?token=…&format=nft     a script for `nft -f -` (sets guaita_banned and guaita_banned6)
GET /api/bans/feed?token=…&format=json    ip, reason, rule, host, strikes, until_ms, seconds_left
GET /api/bans/feed?token=…&format=routeros  a RouterOS script: clear the list, then add every ban
```

Every entry carries the time it has left, so the blocking device expires it on its own. The answer
has an `ETag` (a poll with `If-None-Match` gets a `304` with no body) and `X-Guaita-Bans` with the
count, so a router asking every minute costs nothing.

### The ready-to-run script

**Firewall → Ban feed → Download script** hands out the file for the device you pick, with the
address and the token already inside:

```
GET /api/feed/script?kind=routeros&base=https://guaita.example&set=guaita_banned
    -> attachment: guaita-routeros.rsc  (fetch + /import + a scheduler, every minute)
GET /api/feed/script?kind=shell
    -> attachment: guaita-feed.sh       (curl | nft -f -, for cron)
```

Two decisions behind it:

- **Nothing is written to `/data`.** The file embeds a live credential, so it is generated on demand:
  a copy on disk would survive a revocation and travel into backups. Download it, copy it to the
  device, and if it leaks revoke the token and download another.
- **`base` is where the router reaches the panel**, not what the server thinks its name is: the
  operator's browser origin is the default, and a router on the LAN can be given the container
  address instead. The value goes verbatim into a quoted URL in a file the other device executes, so
  whitespace, quotes and backslashes are refused (`400`) rather than escaped.

Both routes are for an **administrator only** — the file carries the token — and they answer `409`
until a feed token exists.

- **MikroTik**: `/tool fetch` the `routeros` format and `/import` it. See below.
- **Linux**: pipe the `ipset` or `nft` format into `ipset restore -exist` or `nft -f -`.
- **pfSense / OPNsense**: an alias of type *URL Table (IPs)* pointing at the feed; the plain format is
  what it expects, no script needed.

### Pulling the feed from RouterOS

`format=routeros` answers a script, not a list, so the router needs no parser: it fetches the file and
imports it.

```
/tool fetch url="https://guaita.example/admin/api/bans/feed?token=…&format=routeros" \
    dst-path=guaita.rsc mode=https check-certificate=no
/import file-name=guaita.rsc
```

and once a minute:

```
/system scheduler add name=guaita-feed interval=1m policy=read,write,test \
    on-event="/tool fetch url=\"…&format=routeros\" dst-path=guaita.rsc mode=https check-certificate=no; /import file-name=guaita.rsc"
```

The file starts by clearing the list through a guarded `remove` — an unconditional `remove [find]`
aborts the import when the list is empty, which would leave the previous set in place — and then adds
one entry per ban with `timeout=<remaining>`, so every entry expires by itself and a ban lifted in the
panel disappears on the next pass. Two consequences worth knowing:

- **IPv6 goes to `/ipv6 firewall address-list`**: `/ip firewall address-list` is IPv4 only, so both
  menus are cleared when there are v6 bans, and each entry lands in the menu of its family.
- **The router runs this file**, so a ban's reason is a way to inject commands. The comment is
  flattened to a single line, quotes and backslashes are dropped, and it is capped at 48 characters;
  a hostile rule name cannot break out of the quoted string. Do not remove that.

`check-certificate=no` is for the usual case: a panel on the LAN with a self-signed certificate.
Remove it when the panel has a real one. Prefer the `?token=` in the URL over `http-header-field`
only if the URL is not logged anywhere you care about — the header is the cleaner option and
RouterOS accepts it: `http-header-field="Authorization: Bearer ***`.

The list name comes from `set` (default `guaita_banned`) and the file **clears that list first**, so
pointing it at an address-list of your own would wipe it: give it a name nobody else uses.

## Notifications

**Settings → Notifications** turns events into a message on a phone or a chat. Channels are plain
HTTP POSTs, each with the events it subscribes to (empty = all), and the URL and the secret live in
`/data/notify.json` with mode 0600: the API returns only the host and the last characters, so a
channel is changed by adding it again.

- **Webhook**: JSON body (`event`, `severity`, `title`, `detail`, `ts_ms`, `channel`) and, when a
  secret is set, `X-Guaita-Signature: sha256=<hmac>` over the exact body, so the receiver can verify
  it was Guaita. `X-Guaita-Event` names the event.
- **ntfy**: the title travels in the `Title` header, the severity picks the priority, the body is the
  message.
- **Telegram**: the URL is `https://api.telegram.org/bot<token>/sendMessage` and the chat id goes in
  the secret field.

Events: `ban` (the moment a ban is applied), `cert` (a certificate expires within a week), `tunnel`
(cloudflared enabled and not running), `nginx` (the configuration was rejected), `disk` (the volume passed the alert percentage of
Settings → Storage),
`test` (the panel's button). The watchdog checks the conditions once a minute and announces each one
when it appears, then stays quiet until it clears: the same broken tunnel does not ring every minute.

## The About intro

Settings → About opens with a short intro: a starfield, an orb and a music track that starts only
when you press the speaker button. Its media — the bitmap font, two images and a 2 MB track, about
2.2 MB — is **not inside the image**, because the installation has to fit on a router: the panel
fetches it from the project's repository through jsDelivr (`panel/utils/constants.ts`, pinned to the
release tag, with the branch as the fallback for a build that runs ahead of its tag).

- It is the only screen that uses the internet, and only when it is opened. With no route out, or if
  the CDN is unreachable, the tab still runs: starfield, a plain orb, no marquee and no music.
- Nothing else in the panel depends on it, and no other screen makes a request outside the box.

## Development

`./dev.sh` brings up nginx + core in a container with the code mounted and the panel with HMR. The
development image (`docker/dev/Dockerfile`) carries the toolchain, clippy and cargo-watch; the
production one carries none of that.
