# Despliegue

La imagen de producción trae lo justo: **nginx** (1.29, del repositorio oficial) en el camino de
datos, el **core** en Rust y el **panel** ya compilado a estáticos. Node solo se usa en el build;
en ejecución no hay Node, ni Python, ni certbot, ni s6.

```
docker/Dockerfile      → multi-etapa: panel (node) → core (rust) → runtime (nginx)
docker/entrypoint.sh   → arranca el core, espera su config, lanza nginx
docker/nginx.emergency.conf → plantilla mínima si el core no llega a escribir la config
```

## Arquitecturas

La imagen se publica multi-arquitectura desde GitHub Actions (`linux/amd64`, `linux/arm64`,
`linux/arm/v7`). No hay que compilar nada a mano: Docker elige la variante que toca.

| CPU del equipo | Plataforma que se baja |
|---|---|
| x86_64 (servidor, mini PC) | `linux/amd64` |
| Raspberry Pi 4/5, arm64 | `linux/arm64` |
| **RouterOS de 32 bits (ARMv7)** | **`linux/arm/v7`** |

Las bases son Debian (`rust:1-slim-bookworm` y `nginx:1.29-bookworm`) y publican `arm/v7`, así que
el binario del core es glibc corriente: sin musl ni toolchain cruzada. Las dependencias nativas
del core son todas Rust (`rustls`, `ring`, `brotli`, `flate2` con miniz), así que no hay sorpresas
de compilación cruzada.

### Comprobar la arquitectura en RouterOS

```
/system resource print
```

- `architecture-name: arm` → **32 bits**, usa la variante `arm/v7` (la misma etiqueta sirve: el
  manifest elige).
- `architecture-name: arm64` → 64 bits.
- `architecture-name: x86_64` → servidor.

### RouterOS: requisitos que sí importan

- Paquete `container` instalado y habilitado (RouterOS 7.4 o superior). El dispositivo tiene que
  soportarlo; los modelos MIPSBE no sirven.
- **Almacenamiento**: la imagen ocupa ~150 MB en disco y `/data` crece con certificados,
  historial y logs. Reserva 1 GB y monta `/data` en el disco, no en tmpfs.
- **Memoria**: el runtime en reposo son ~40 MB (nginx + core). En equipos de 128 MB de RAM va
  justo; con 256 MB entra, pero no le pongas además otros contenedores.
- **Red**: RouterOS no da *host networking*. Se crea un `veth` en un bridge con IP propia y el
  firewall del router hace `dst-nat` de 80/443 al contenedor. El panel (8090) se deja solo para la
  LAN.
- El contenedor no necesita privilegios ni dispositivos.

```
/interface/veth/add name=veth-guaita address=172.20.0.2/24 gateway=172.20.0.1
/interface/bridge/port/add bridge=bridge-lan interface=veth-guaita
/container/add remote-image=ghcr.io/USUARIO/guaita:latest interface=veth-guaita \
    root-dir=guaita/rootfs mounts=guaita-data
/ip/firewall/nat/add chain=dstnat protocol=tcp dst-port=80,443 action=dst-nat to-addresses=172.20.0.2
```

## Variables de entorno

| Variable | Defecto en la imagen | Para qué |
|---|---|---|
| `GUAITA_ADMIN_PORT` | `8090` | Panel y API (HTTP, a propósito) |
| `GUAITA_HOSTS_PORT` | `80` | Vhosts HTTP (y retos ACME) |
| `GUAITA_HTTPS_PORT` | `443` | Vhosts HTTPS |
| `GUAITA_DATA_DIR` | `/data` | Estado completo (montar volumen) |
| `GUAITA_PANEL_DIR` | `/usr/share/guaita/panel` | Panel estático |
| `GUAITA_API_ADDR` | `127.0.0.1:3080` | API interna del core |
| `GUAITA_ACME_DIRECTORY` | Let's Encrypt producción | Cambiar a staging o a Pebble |
| `GUAITA_ACME_CA` | vacío | Raíz extra para ACME (Pebble, CA propia) |
| `GUAITA_PUBLIC_URL` | vacío | Base de los enlaces del correo |
| `RUST_LOG` | `guaita=info,info` | Nivel de log |

Los puertos públicos también se cambian en caliente desde **Networking** (se guardan en
`/data/network.json` y pesan más que el entorno, que solo es el valor inicial).

## /data

```
/data
├── hosts.json      vhosts
├── rules.json      reglas de acción y vínculos por host
├── access.json     usuarios y listas de acceso
├── streams.json    proxies TCP/UDP
├── network.json    puertos públicos e interfaces
├── auth.json       cuenta del panel (argon2)
├── certs/<id>/     fullchain.pem + privkey.pem
├── acme/           cuenta ACME y retos http-01
├── nginx/          nginx.conf generado, bans.map, htpasswd de acceso
├── history/        versiones de cada host
└── logs/           nginx-access.log, nginx-error.log, stream-access.log
```

Nada de esto se edita a mano: el core es el único escritor de `nginx/`.

## Actualizar

```
docker pull ghcr.io/USUARIO/guaita:latest
# recrear el contenedor con el mismo /data
```

El estado vive en `/data`; la config de nginx se regenera al arrancar. Si el render no pasa
`nginx -t`, el contenedor no levanta nginx con una config rota: se queda la plantilla mínima del
panel para poder entrar a arreglarlo.

## Panel con HTTPS

El puerto de administración va en claro **a propósito**: un certificado caducado ahí dejaría al
operador fuera de su propio panel. Para servirlo con TLS, ACME y hasta una lista de acceso, se
crea un host normal apuntando a `http://127.0.0.1:<GUAITA_ADMIN_PORT>` con **inspección
apagada**; nginx se proxyaría a sí mismo y el listener de socorro se queda como red de seguridad.

## Desarrollo

`./dev.sh` levanta nginx + core en un contenedor con el código montado y el panel con HMR. La
imagen de desarrollo (`docker/dev/Dockerfile`) lleva toolchain, clippy y cargo-watch; la de
producción no lleva nada de eso.
