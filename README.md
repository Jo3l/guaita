# Guaita

Managed reverse proxy with a web panel, per-host traffic inspection and anti-abuse.
nginx on the data path; a purpose-built core in Rust.

> Status: **functional MVP**. Proxy, panel, ACME certificates, rules, bans, access lists and
> TCP/UDP proxies. A multi-architecture image is available for production; see
> [`docs/deployment.md`](docs/deployment.md).

## Documents

| Document | Contents |
|---|---|
| [`docs/deployment.md`](docs/deployment.md) | Image, RouterOS (32-bit ARM), variables, `/data` and upgrades |
| [`docs/REPORT.md`](docs/REPORT.md) | Report v2: requirements, analysis of wirust/NPM/TransMule, architecture, naming, risks |
| [`docs/plans/2026-11-25-mvp.md`](docs/plans/2026-11-25-mvp.md) | Implementation plan (phases 0–3 in detail) |
| [`docs/adr/0002-nginx-on-the-path.md`](docs/adr/0002-nginx-on-the-path.md) | Current decision: nginx in front, own core, UI ported from TransMule |
| [`docs/adr/0003-advanced-configuration.md`](docs/adr/0003-advanced-configuration.md) | nginx snippet validated against the real binary, visible version, history and preflight |
| [`docs/adr/0004-rust-and-typescript-stack.md`](docs/adr/0004-rust-and-typescript-stack.md) | Rust in the core, TypeScript in the panel; Node does not run in production |
| [`docs/adr/0001-data-plane.md`](docs/adr/0001-data-plane.md) | Earlier decision, superseded |

## The idea in four lines

1. **nginx** terminates TLS, serves static files and applies the real per-host configuration. The
   advanced snippet is edited in CodeMirror 6 and validated live with `nginx -t`, with the version
   and modules on screen, history with rollback, and a preflight before updating the image.
2. **core** (Rust) sits behind it over a Unix socket: it sees the full HTTP exchange, stores flows
   per host, applies rules and blocks clients.
3. **panel** is a Nuxt 3 SPA, with the `S*` components and the tron/sark/florida themes ported from
   TransMule. English and Spanish, switchable in Settings → Language.
4. **bans** live in the core, in nginx (`geo` + batched reload) and, on RouterOS, in the router
   firewall via address-list.

## Open decisions

See §23 of the report: name (**Guaita** recommended), inspection on by default, armv5 support and
the timing of L4 streams.

## Development

```bash
./dev.sh            # starts nginx + core and the panel on :3000 (Ctrl-C stops everything)
./dev.sh net        # detected interfaces and LAN IP
./dev.sh logs core  # container logs
./dev.sh shell      # shell inside the container (nginx + cargo)
./dev.sh down       # stops and removes the container, keeps data/
./dev.sh status     # container state + core health
./dev.sh reset      # removes container, cargo volumes and data/dev
```

| URL | What it is |
|---|---|
| `http://127.0.0.1:8090/admin/` | panel through nginx (the production path) |
| `http://127.0.0.1:3000/admin/` | panel directly with HMR |
| `http://127.0.0.1:8091/` | managed hosts (each by its `Host`; `dev.guaita.local`) |
| `http://127.0.0.1:3080/api/health` | core API (loopback only) |

From another device on the LAN, `./dev.sh net` prints the IP to use
(`http://192.168.x.x:8090/admin/`). Details in
[`docs/adr/0006-development-environment.md`](docs/adr/0006-development-environment.md).

## Licence

GPL-3.0-only. See [`LICENSE`](LICENSE).
