# ADR 0006 — Development environment

- **Status:** accepted
- **Date:** 2026-11-25
- **Related:** ADR 0002 (nginx on the path), ADR 0004 (stack)

## Context

In production the product is **one container** with nginx and the core; the panel is static files that
nginx serves at `/admin/`. If the development environment does not reproduce that shape (`/data` paths,
`nginx -t`, reload, Unix socket), failures appear late, already in the RouterOS packaging.

At the same time development has to be fast: core in Rust and panel in Vue, with changes being applied
on the fly while the thing runs.

## Decision

1. **`./dev.sh` is the only entry point.** With no arguments it brings everything up and leaves the panel in
   the foreground; `down`, `logs`, `shell`, `net`, `status` and `reset` cover the rest.
2. **A single compose service (`guaita`) with nginx inside**, just like production: nginx
   installed in the image, `/data` mounted from the repo and the core launched with
   `cargo watch -x run` over `core/` mounted at `/src`. The binary is not baked into the development
   image: it is recompiled on save.
3. **`network_mode: host` in development.** That way the core enumerates the machine's real
   interfaces (`enp1s0` → `192.168.x.x`), not the Docker bridge's `eth0`, and there is no need to publish
   ports. In production it is still bridge + veth (RouterOS).
4. **Panel on the host with HMR** (`nuxt dev`, :3000, `baseURL: /admin/`). nginx (:8090) proxies
   `/admin/` to the panel and `/admin/api/` to the core, so the production path is exercised
   daily; going in directly through `:3000` also works.
5. **Data plane always over a Unix socket** (`/data/guaita.sock`); the **administration API
   is TCP on loopback** (`127.0.0.1:3080`). nginx reaches it as `127.0.0.1:3080` and the panel
   as `/admin/api` (same origin, no CORS).
6. **Network discovery in the core**: `GET /api/system/network` enumerates interfaces (name,
   MAC, IPv4/IPv6, netmask, state) and suggests the LAN IPv4. The panel shows that data and
   offers the `http://<ip>:8090/admin/` link to open the panel from another device.
7. **Development ports:** 3000 panel (host), 3080 core API (loopback), 8090 panel
   through nginx, 8091 test vhost that enters the core over the Unix socket. Production: 80/443.

## Consequences

- **Positive:** parity of paths and of the nginx binary; real hot reload in Rust
  (~1–2 s) and in Vue (instant); the panel is tested through the same path as in production; from
  day one you can see the LAN IP you are going to access it with.
- **Negative:** `network_mode: host` is Linux only (on macOS you would see the VM's interfaces;
  accepted: development is Linux); the first compilation downloads all the dependencies;
  `target/` goes in a volume so as not to dirty the host.
- **Known limitation:** the development nginx configuration is static
  (`docker/dev/nginx.conf.tmpl`, with ports per environment). From F2 on the core generates it in `/data/nginx` and that file
  disappears.
