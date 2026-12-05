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
- **Storage**: the image takes ~150 MB on disk and `/data` grows with certificates, history and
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
├── certs/<id>/     fullchain.pem + privkey.pem
├── acme/           ACME account and http-01 challenges
├── nginx/          generated nginx.conf, bans.map, access htpasswd
├── history/        versions of each host
└── logs/           nginx-access.log, nginx-error.log, stream-access.log
```

None of this is edited by hand: the core is the only writer of `nginx/`.

## Updating

```
docker pull ghcr.io/jo3l/guaita:latest
# recreate the container with the same /data
```

State lives in `/data`; the nginx config is regenerated on start. If the render doesn't pass
`nginx -t`, the container does not bring nginx up with a broken config: the panel's minimal
template stays so you can get in and fix it.

## Panel over HTTPS

The administration port is plaintext **on purpose**: an expired certificate there would lock the
operator out of their own panel. To serve it with TLS, ACME and even an access list, a normal host
is created pointing at `http://127.0.0.1:<GUAITA_ADMIN_PORT>` with **inspection off**; nginx would
proxy to itself and the emergency listener stays as a safety net.

## Development

`./dev.sh` brings up nginx + core in a container with the code mounted and the panel with HMR. The
development image (`docker/dev/Dockerfile`) carries the toolchain, clippy and cargo-watch; the
production one carries none of that.
