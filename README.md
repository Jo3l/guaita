<p align="center">
  <picture>
    <img src="docs/brand/guaita-logo-vervet.svg" width="360" alt="Guaita logo: a lowercase wordmark whose letter g holds an eye that watches">
  </picture>
</p>

<h1 align="center">Guaita</h1>

<p align="center">
  <strong>Self-hosted reverse proxy with a web panel.</strong><br>
  nginx on the data path, a purpose-built core in Rust, and per-host traffic inspection,
  anti-abuse rules, automatic HTTPS and TCP/UDP streams.
</p>

<p align="center">
  <a href="#quick-start"><img alt="Docker image on GHCR" src="https://img.shields.io/badge/docker-ghcr.io%2Fjo3l%2Fguaita-2496ed?logo=docker&logoColor=white"></a>
  <img alt="Platforms: amd64, arm64 and arm/v7" src="https://img.shields.io/badge/platforms-amd64%20%7C%20arm64%20%7C%20arm%2Fv7-informational">
  <a href="LICENSE"><img alt="License: GPL-3.0-only" src="https://img.shields.io/badge/license-GPL--3.0--only-blue"></a>
  <a href="https://github.com/Jo3l/guaita/actions/workflows/tests.yml"><img alt="Tests workflow" src="https://github.com/Jo3l/guaita/actions/workflows/tests.yml/badge.svg"></a>
  <a href="https://github.com/Jo3l/guaita/actions/workflows/image.yml"><img alt="Image build workflow" src="https://github.com/Jo3l/guaita/actions/workflows/image.yml/badge.svg"></a>
  <a href="https://jo3l.github.io/guaita/"><img alt="Official website" src="https://img.shields.io/badge/website-jo3l.github.io%2Fguaita-2dd4bf"></a>
</p>

**Guaita** (Catalan for *lookout*, as in *torre de guaita*, watchtower) is a **managed reverse
proxy** for home labs and small deployments. It does not hide nginx behind an abstraction: nginx is
still the thing terminating TLS and serving bytes, but its configuration is rendered, validated and
reloaded by a core written in Rust, and everything it needs — hostnames, certificates, access lists,
rules, bans — is edited in a web panel that ships as static files.

The point is not another YAML file: it is **seeing** what goes through your proxy and **acting** on
it. Each host can be inspected (with response capture bounded per flow), attack traffic can be
blocked by rules with a dry-run mode, and blocked clients are banned in the core and in nginx at
the same time, without a reload storm.

**Website:** <https://jo3l.github.io/guaita/> — the product pages and the documentation, rendered from
`site/`.

> **Status:** early but usable (v0.1.1). Proxying, ACME, rules, bans, access lists, TCP/UDP streams,
> 2FA, Cloudflare Tunnel, HTTP/2, gzip, rate limits, forward auth and client certificates are
> implemented and covered by tests. Configuration files may still change between minor versions.

## Contents

- [Features](#features)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Per-host configuration](#per-host-configuration)
- [Documentation](#documentation)
- [Development](#development)
- [FAQ](#faq)
- [Licence](#licence)

## Features

| Area | What you get |
|---|---|
| **Reverse proxy** | Virtual hosts by hostname with one or several upstreams (round robin, least connections, backups), WebSocket, gRPC, custom prefix, request/response headers, redirect/HTML/404/444 responses and reusable locations (`location ^~ /path`). |
| **Automatic HTTPS** | Self-signed certificate on activation, then Let's Encrypt over **ACME HTTP-01 or DNS-01** (manual TXT records or Cloudflare, deSEC, DuckDNS and Porkbun accounts) with wildcards and staging, renewal every 6 hours (issues when less than 30 days remain). Per-host `force_https` 301, HSTS with `includeSubDomains`, security headers and OCSP stapling. |
| **Traffic inspection** | Optional per host. The core sits on a Unix socket, sees the whole exchange, keeps flows in memory with hard caps and stores a bounded copy of the body; the panel lists them and the rule simulator replays them. |
| **Anti-abuse rules** | Rules by request attributes (including country, ASN and hosting class), by behaviour (response phase, counted per visitor or address over a window) and by DOM rewrite. Seeded rule set, `dry_run` per rule, allowlist always wins; blocked AS numbers cut or ban from the log. |
| **Bans** | Enforced in the core on every request and in nginx through `geo` + a batched map (5 s dumps, reload rate limit, `nginx -t` before the atomic rename), with a per-host challenge-or-IP ladder and a signed visitor cookie that keeps a challenge to one person behind a shared NAT. IPv6 bans and limits use `/64`, community lists accept CIDR prefixes, and **Never block**/trusted proxies/hidden gateways guard the network edges. Manual bans cancel automatic ones; evidence keeps rule, score and five requests. |
| **Access control** | Users (password stored only as the `$apr1$` hash nginx understands), access lists with allowed/denied networks, bound per host. `satisfy any` so an allowed IP is not asked for a password; ACME challenges exempt. |
| **Delivery per host** | HTTP/2 (ALPN, on by default), gzip with a fixed type list, request rate and simultaneous connection limits with 429 (IPv6 counted by `/64`), custom locations that can be LAN-only or denied, all decided per host. |
| **Identity** | Panel with TOTP **2FA**, sessions and an audit trail. For the apps: **forward auth** against oauth2-proxy/Authelia, and **mTLS** with your own CA when the client is a machine. |
| **Layer 4** | TCP/UDP streams on their own ports, several destinations, PROXY protocol, address allow/deny rules, connection limits, country policies and bans, logged in the same `nginx.conf` and applied in the same validated reload. |
| **No public IP?** | **Cloudflare Tunnel** support: sign in with `cloudflared tunnel login`, create the tunnel, and mark hosts to publish; the core writes the ingress config, restarts `cloudflared`, creates the DNS CNAME and configures `real_ip` so rules, bans and the allowlist see the real client. |
| **Geolocation** | DB-IP Lite country and ASN databases downloaded automatically into `/data/geoip` (IP Geolocation by DB-IP, CC BY 4.0); every lookup happens in the core so no visitor IP leaves the installation. Free of charge and no account. |
| **Panel** | Nuxt 3 compiled to static files, served by nginx. No Node, no Python, no certbot, no database: JSON in `/data`. English and Spanish, three themes, live topology diagram with the detected public IP, active upstream probes and daily configuration backups. |
| **Operations** | Version and modules of nginx on screen, history with rollback, preflight before switching image, multi-architecture image (`amd64`, `arm64`, `arm/v7` for 32-bit RouterOS), IPv6 detection. |

## Quick start

```bash
docker run -d --name guaita \
  --restart unless-stopped \
  -p 80:80 -p 443:443 -p 8090:8090 \
  -v guaita-data:/data \
  ghcr.io/jo3l/guaita:latest
```

Open `http://<server>:8090/admin/`, create the account and add your first host.

> The panel is published on `8090` because it has to be reachable from your network, and it speaks
> plain HTTP with a password. Bind it to the LAN interface (`-p 192.168.1.10:8090:8090`) or put it
> behind a Guaita host with TLS and an access list.

The panel listens in plain HTTP **on purpose**: a broken certificate there would lock you out of
your own proxy. To serve it over HTTPS, create a normal host pointing at `http://127.0.0.1:8090`
with inspection off — nginx then proxies to itself and the plain listener stays as a safety net.

The administration port is a startup value; the public ones can also be changed later in
**Networking**:

| Variable | Default | What it is |
|---|---|---|
| `GUAITA_ADMIN_PORT` | `8090` | Panel and API (plain HTTP, loopback-friendly) |
| `GUAITA_HOSTS_PORT` | `80` | HTTP virtual hosts and ACME challenges |
| `GUAITA_HTTPS_PORT` | `443` | HTTPS virtual hosts |
| `GUAITA_DATA_DIR` | `/data` | All the state: hosts, certificates, rules, bans, history, logs |
| `GUAITA_PUBLIC_IP` | detected | Address shown in the diagram; set it when detection is not the truth (CGNAT, tunnel) |

Any Linux host with Docker works; the runtime sits at around 40 MB of memory and `/data` grows
with certificates, history and logs. On RouterOS the container runs behind a `veth` with its own IP
and the router does `dst-nat`; the 32-bit units need the `arm/v7` variant of the same tag. Requirements, firewall commands and the
`/data` layout are in [`docs/deployment.md`](docs/deployment.md).

## How it works

```mermaid
flowchart LR
  C[Clients<br/>Internet or LAN] -->|80 · 443| N["nginx 1.29<br/>TLS · HTTP/2 · gzip · limits"]
  N -->|inspect on| K["core · Rust<br/>flows · rules · bans"]
  N -->|inspect off| A[Your application]
  K --> A
  K --- D[("/data<br/>hosts · rules<br/>certs · bans")]
  N -.->|serves| P[panel · Nuxt static]
```

1. **nginx** is the only component on the data path and the only one that speaks TLS. The core
   renders its configuration to a temporary file, runs `nginx -t` against the complete config and
   only then renames it and reloads with a short debounce. If the render fails, the last valid
   configuration stays and the host is flagged with the error.
2. The **core** (Rust) sits behind nginx on a Unix socket. The host is passed as a header and routed
   by id, never by `Host`; the client IP comes from `X-Forwarded-For` because the peer is the socket.
   It keeps the flow store in memory (capped by number and bytes), evaluates rules and applies bans.
3. The **panel** is a Nuxt 3 SPA compiled at build time. Node never runs in production, and the API
   shares the origin, so there is no CORS.
4. **Bans** are enforced twice: in the core for inspected hosts, and in nginx through a `geo` map
   refreshed in batches so a burst of attacks does not turn into a reload loop.

## Per-host configuration

Everything that can be decided per site is, instead of a global switch:

- **Origin**: upstream URL(s), weight, backup, balance method, prefix, `proxy_*` headers, timeouts.
- **TLS**: certificate source (self-signed or ACME), `force_https`, HSTS and OCSP stapling.
  TLS 1.2 and 1.3 only; no older protocol is offered.
- **Delivery**: HTTP/2 on/off, gzip on/off.
- **Limits**: requests per second, burst, simultaneous connections and a measure-only mode; loopback
  and private ranges are never throttled.
- **Access**: basic auth users, IP allowed/denied networks, delegated authentication (`auth_request`)
  and client certificates.
- **Behaviour**: inspection on/off, gRPC, WebSocket, custom locations, and the rule bindings.

## Documentation

| Document | Contents |
|---|---|
| [Official website](https://jo3l.github.io/guaita/) | Features, the inspector, the router and enterprise pages, documentation and benchmarks, as HTML |
| [`docs/deployment.md`](docs/deployment.md) | Production image, RouterOS (32-bit ARM), variables, `/data`, upgrades |
| [`docs/REPORT.md`](docs/REPORT.md) | Report: requirements, analysis of the field, architecture, risks |
| [`docs/adr/`](docs/adr) | Architecture decisions with the alternatives that were discarded |
| [`docs/plans/`](docs/plans) | Implementation plans |
| [`docs/brand/`](docs/brand) | Logo and visual identity (SVG, animated HTML) |
| [`AGENTS.md`](AGENTS.md) | The rules the codebase is held to |

## Development

```bash
./dev.sh             # nginx + core in a container, panel with HMR on :3000
./dev.sh net         # detected interfaces and LAN address
./dev.sh logs core   # container logs
./dev.sh shell       # shell inside the container (nginx + cargo)
./dev.sh down        # stop and remove the container, keep data/
./dev.sh status      # container state and core health
./dev.sh reset       # remove container, cargo volumes and data/dev
```

| URL | What it is |
|---|---|
| `http://127.0.0.1:8090/admin/` | Panel through nginx (the production path) |
| `http://127.0.0.1:3000/admin/` | Panel directly, with hot reload |
| `http://127.0.0.1:8091/` | Managed hosts, by their `Host` header (`dev.guaita.local`) |
| `http://127.0.0.1:3080/api/health` | Core API (loopback only) |

`cargo test` (unit and integration, with a real `nginx -t`), `cargo fmt --check` and
`npx nuxi typecheck` are the gates; CI runs them on every push, and the image workflow builds the
three architectures. See [`docs/adr/0006-development-environment.md`](docs/adr/0006-development-environment.md).

## FAQ

**Is it a drop-in replacement for another reverse-proxy manager?**
No. It is a different trade: nginx as the data plane, a web panel instead of labels or a dynamic
configuration file, and an inspection/rule engine instead of middleware. If your configuration
lives in Docker labels, a label-driven proxy will fit better; if you want to *see* the traffic and
block it, that is what Guaita adds.

**Does it need a database, Redis or a message queue?**
No. State is JSON under `/data`, written by the core. Certificates are files.

**Does Node run in production?**
No. Nuxt compiles to static files and nginx serves them. Node is only used in the image build.

**Can I use it without a public IP or with CGNAT?**
Yes: a Cloudflare Tunnel host publishes through `cloudflared` (supervised by the core, no extra
runtime) and the HTTPS redirect is disabled for it, because the certificate lives at Cloudflare's
edge. IPv6-only setups work too. See the
[Cloudflare Tunnel guide](https://jo3l.github.io/guaita/docs/cloudflare.html) for the walkthrough.

**Which platforms are supported?**
The image is multi-architecture: `linux/amd64`, `linux/arm64` and `linux/arm/v7` — the last one is
what 32-bit RouterOS accepts.

## Licence

GPL-3.0-only. See [`LICENSE`](LICENSE). The panel's `S*` components and themes are ported from
TransMule, same licence.
