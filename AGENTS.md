# AGENTS.md — Guaita

Proxy inverso gestionado: panel web, inspección de tráfico por host y anti-abuso.
nginx en el plano de datos; core propio en Rust; panel Nuxt 3.

## Reglas no negociables

- **Licencia GPL-3.0-only.** Todo el producto (core y panel) es GPL-3.0-only; el texto está en
  `LICENSE`. Se puede **portar** código GPL-3.0 propio (TransMule) y de terceros compatibles
  (wirust, acme.sh). **No** se copia nada **AGPL** (nginx-ui, pangolin) —arrastraría el producto
  a AGPL-3.0— ni **GPL-2.0-only** (fail2ban), incompatible con GPLv3. `research/` es solo lectura
  para estudiar lógica, salvo lo que permita esta regla.
- **Lenguajes:** core en Rust; panel en TypeScript. **Node no se ejecuta en producción**: Nuxt
  compila a estáticos.
- **nginx es el único componente de terceros en ejecución, con una excepción: `cloudflared`**
  (Apache-2.0, binario de Go de Cloudflare) cuando el usuario configura un túnel. No añadir Node,
  Python, certbot, s6 ni ningún otro binario al contenedor.

## Imagen y CI

- `docker/Dockerfile` es la imagen de producción (multi-etapa: panel con Node → core Rust →
  runtime nginx 1.29). **Node no se ejecuta en producción**: `nuxt generate` deja estáticos en
  `/usr/share/guaita/panel` y nginx los sirve con `alias` (`GUAITA_PANEL_DIR`); sin esa variable
  el render vuelve a proxyar al servidor de desarrollo.
- La imagen se publica **multi-arquitectura** (`linux/amd64`, `linux/arm64`, `linux/arm/v7`) desde
  `.github/workflows/image.yml`. El arm/v7 es obligatorio: RouterOS de 32 bits solo acepta esa.
  `rust:1-slim-bookworm` y `nginx:1.29-bookworm` publican arm/v7, así que el core es glibc normal.
- `tests.yml` instala el nginx del repositorio oficial antes de `cargo test`: el de Ubuntu no
  tiene `http2 on;` y los tests aplican el render con `nginx -t` de verdad. `cargo fmt --check` es
  puerta de calidad.
- El contexto del build lo recorta `.dockerignore` (research/, data/, core/target, node_modules).

## Entorno

- **`./dev.sh` es el punto de entrada para desarrollar.** Arranca nginx + core en un contenedor
  y el panel con HMR; no se levantan las piezas a mano (ADR 0006).
- El desarrollo usa `network_mode: host` para ver las interfaces reales; producción sigue siendo
  bridge + veth.
- Los **puertos públicos** (HTTP/HTTPS) viven en `/data/network.json` y se editan en Networking;
  `GUAITA_HOSTS_PORT` y `GUAITA_HTTPS_PORT` solo son el valor inicial (0 en la preferencia = usar
  el entorno). Cambiarlos pasa por el mismo pipeline de nginx (render → `-t` → reload) y se
  revierten si falla. Si el contenedor publica puertos con Docker, el mapeo del host se cambia
  fuera del panel; el puerto de administración sigue siendo de arranque.
- Los cambios en `core/` se recompilan al guardar; los del panel recargan solos.
- `core/target` es un volumen escrito por root: `cargo` en el host falla con *Permission denied*.
  Los tests y el clippy se lanzan dentro del contenedor:
  `docker exec -e PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin -e CARGO_HOME=/usr/local/cargo -e RUSTUP_HOME=/usr/local/rustup -w /src guaita-dev-guaita-1 cargo test`.
- El entrypoint corre `cargo watch` en segundo plano y hace `wait`: con el hijo en primer plano el
  trap no se ejecuta y el contenedor se come los 10 s de gracia de Docker antes del SIGKILL.
- `Ctrl-C` deja todo parado en ~1 s (panel por `lsof`, contenedor por `compose stop`) y conserva
  `data/`; solo `./dev.sh reset` borra volúmenes y datos.

## nginx (el core es el único escritor)

- Nadie edita `/data/nginx` a mano. El core renderiza, valida y recarga.
- Pipeline obligatorio: render a `.tmp` → `nginx -t -c /data/nginx/nginx.conf` (config
  completa) → `rename` atómico → reload con debounce 2 s.
- Si falla: se conserva la última config válida y el host queda marcado con el error. Un guardado
  roto es un error de UI, nunca una caída.
- El snippet avanzado es entrada hostil: balance de llaves, prohibir `server`/`http`/`stream`/
  `events` de primer nivel, y comprobar que el número de `server{}` iguala el de hosts activos.
- Errores de `nginx -t` mapeados a la línea **del snippet**, no del fichero generado.
- Certificado y config se sustituyen en la misma transacción.
- `geo` va en `http`; includes con ruta absoluta; `if` solo con `return`/`rewrite ... last`.
- Bans: lote cada 5–10 s, tope de recargas por minuto.
- TLS por host: `force_https` genera **dos** bloques (HTTP que responde 301 y HTTPS con la app) y
  el reto ACME se queda en el HTTP; `hsts` añade `Strict-Transport-Security` y `ocsp` enciende
  `ssl_stapling` con un `resolver` en el bloque `http`. El conteo de `server{}` del apply cuenta
  ese bloque extra.
- **HTTP/2 va por host** (`http2`, activo por defecto) y se emite dentro de su `server{}`; `grpc`
  lo fuerza. Antes era global y activaba h2c en el puerto claro de todos los hosts.
- **gzip por host** (`gzip`, activo por defecto): tipos fijos (texto, CSS, JS, JSON, SVG), sin
  `text/event-stream` para no romper SSE. Brotli exigiría un módulo que la imagen no trae.
- **Límites por host** (`limits`): zonas en `http{}` sobre `map $remote_addr $guaita_limit_key`,
  que deja la clave vacía para loopback y rangos privados (sin clave, nginx no cuenta: la
  allowlist gana, como en las reglas). Se emite `limit_req ... burst=max(1, burst) nodelay`
  (nginx rechaza `burst=0` y sin `nodelay` solo encola) y `limit_conn`, ambos con **429**;
  `limit_req_dry_run` mide sin cortar.
- **ForwardAuth por host** (`forward_auth`): `auth_request` más una location interna
  `/_guaita_forward_auth` (con `auth_request off` y sin cuerpo) que pregunta al servicio y exige
  2xx; un 401 va al `login_url` con `?rd=<url original>`. El reto ACME lleva `auth_request off`.
  Usuario, email y grupos viajan al backend como `X-Auth-Request-*`.
- **mTLS por host** (`client_tls`): la CA en PEM se escribe en `nginx/client-ca/<host_id>.pem`
  antes de `nginx -t`; `ssl_verify_client` en `on` (obligatorio) u `optional`, y con `headers` la
  identidad va al backend como `X-Client-Verify` / `X-Client-DN`. Exige TLS activo.
- Ubicaciones propias (`locations`): `location ^~ <ruta>` (o `= <ruta>`) antes del `location /`,
  con su `proxy_pass` y cabeceras de WebSocket. No pasan por el core, así que no se inspeccionan.
- Listas de acceso: `allow`/`deny` en el `server{}` y `auth_basic` con
  `<conf_dir>/access/<host_id>.htpasswd`, que el core escribe antes de `nginx -t`. Con IPs
  permitidas y usuarios se emite `satisfy any`: la IP permitida no teclea contraseña. El reto
  ACME lleva `auth_basic off; allow all;` porque Let's Encrypt no sabe autenticarse, y los hosts
  que responden con `return` (HTML, redirección, 404, 444) cortan antes de la fase de acceso: ahí
  la lista no se aplica.
- Bans: lote cada 5–10 s, tope de recargas por minuto.
- Versión de nginx y módulos visibles en la UI; preflight de todos los vhosts antes de cambiar
  de imagen.

## Core

- Escucha en **socket Unix**; el vhost llega en `X-Host-Id` y se enruta por ese id, nunca por
  `Host`.
- La IP del cliente se toma de `X-Forwarded-For` solo porque el peer es el socket.
- Captura con `Tee` acotado: el cuerpo se reenvía íntegro aunque solo se guarden N bytes.
- Store en memoria con doble tope (`max_flows`, `max_memory`); nada de cuerpos en SQLite.
- Inspección opcional por host (`inspect: on/off`); apagada = nginx va directo al app.
- Un upstream `https://` se habla desde el core con las raíces del sistema (verificación de
  nombre incluida); el upgrade de WebSocket hacia https exige inspección apagada, porque el túnel
  del core es TCP pelado.
- Certificados en `/data/certs/<host_id>`: activar TLS genera un autofirmado; `acme` añade
  HTTP-01 (el reto se sirve desde `/data/acme` en cada vhost, antes del upstream). La renovación
  corre cada 6 h y emite cuando quedan menos de 30 días; la primera pasada al arrancar es
  inmediata y los hosts desactivados no se reintentan, porque sin vhost no hay reto.

## Capa 4 (streams)

- Página **Streams**: un puerto de escucha y destinos `host:puerto` (TCP o UDP, varios destinos con
  round robin o least_conn, `PROXY protocol` opcional). Vive en `/data/streams.json` y se sirve
  desde un bloque `stream{}` en el **mismo** `nginx.conf`, así que entra en el mismo `-t` y la
  misma recarga; el conteo de `server{}` del apply solo mira la parte `http{}`.
- El `access_log` de `stream` necesita su propio `log_format` (el `combined` de http no existe
  ahí). Los puertos por debajo de 1024 y los del panel/API/hosts/HTTPS están vetados.
- No pasan por el core: ni inspección, ni reglas, ni bans, ni flujos. Es un proxy de bytes.

## Túnel de Cloudflare (cloudflared)

- **`cloudflared` es el único tercero permitido además de nginx**: binario oficial de Cloudflare
  (Apache-2.0, Go) con builds `linux-amd64`, `arm64`, `arm` y `armhf` (este cubre arm/v7). Se
  permite por lo que resuelve, no como puerta a otros binarios.
- Es la salida cuando el router está detrás de CGNAT o no hay puerto que exponer: la conexión es
  **saliente** (QUIC 7844, fallback TCP 443) y no requiere IP pública ni reenvío. El **servicio es
  propietario y no se puede auto-hospedar**: el edge y el protocolo son de Cloudflare, así que no se
  reimplementa en el core. Para hostnames propios hace falta un dominio alojado en Cloudflare.
- **Los certificados de `/data/certs` no participan**: el navegador valida el certificado del edge
  (Universal SSL del dominio; los subdominios de segundo nivel necesitan Advanced Certificate o
  Total TLS). El tramo Cloudflare↔cloudflared va cifrado aparte, con independencia del modo SSL de
  la zona.
- El flag **`tunnel` del host** (`/data/hosts.json`) es lo que apaga `force_https` en el render
  (`https_only()`), porque el redirect volvería a nginx (`ERR_TOO_MANY_REDIRECTS`). Los demás
  ajustes del host siguen; TLS y ACME quedan para la LAN y el panel lo avisa.
- Con túnel, **TLS y ACME del host son redundantes**: el reto HTTP-01 puede atravesarlo, pero gasta
  cuota para un certificado que nadie valida. Van apagados salvo en el modo HTTPS de origen.
- Con el túnel activo el render emite en `http{}` `set_real_ip_from <source>;
  real_ip_header CF-Connecting-IP;`, y **solo** desde esa dirección: si se aceptara de cualquier
  origen la cabecera sería falsificable. `source` por defecto es `127.0.0.1` (cloudflared en el
  contenedor); con cloudflared en el host se pone la puerta de Docker. Sin esto todo el tráfico
  parece 127.0.0.1: la allowlist de loopback gana y ni reglas, ni bans, ni las IPs del panel son
  reales.
- Por el túnel pasan HTTP(S), WebSocket y gRPC; **no** Capa 4 (streams), que exige `cloudflared
  access` en cada cliente. Cloudflare Access, si se usa, se suma a las listas del host y corta antes.
- **El core lanza y vigila `cloudflared`** solo si hay token guardado: reintentos con espera
  creciente (5 s → 60 s) y parada al desactivar; el fallo se ve en Networking con las últimas
  líneas del proceso. El token vive en `/data/tunnel.json` (0600), la API nunca lo devuelve (solo
  `token_hint`) y no entra en la auditoría. Sin token no se ejecuta nada.
- En el diagrama, con túnel activo, la entrada es un nodo **Cloudflare** entre internet y nginx (la
  IP pública deja de ser el camino de acceso); cada host tunelado lleva el badge `túnel CF`.
- El túnel es opcional: sin él Guaita funciona igual con reenvío de puertos, LAN o Tailscale.

## Acceso

- Página **Acceso** (menú principal): usuarios y listas. Un usuario es nombre + contraseña; la
  contraseña se guarda como hash `$apr1$` (el que valida `auth_basic`, no argon2) y nunca se
  escribe en claro. Las listas agrupan usuarios y llevan IPs/redes permitidas y denegadas.
- Un host vincula listas enteras y usuarios sueltos en su pestaña **Acceso**; la unión es lo que
  pide nginx. Sin usuarios no hay `auth_basic`; la regla de IP sigue viva.
- `/data/access.json` es la verdad; el panel nunca ve hashes en la lista (solo nombre). Borrar un
  usuario o una lista limpia las referencias de todos los hosts.

## Panel

- El **puerto de administración va en claro a propósito**: un TLS mal configurado ahí deja al
  operador fuera de su propio panel. Para servirlo con HTTPS, ACME y hasta una lista de acceso, se
  crea un host normal apuntando a `http://127.0.0.1:<puerto de administración>` con `inspect:
  off`; nginx se proxyaría a sí mismo y el `listen` de administración se queda como red de
  seguridad.
- El panel no se bloquea nunca por bans (`if ($guaita_blocked)` va solo en los hosts), y esa misma
  regla es la que justifica lo anterior.

- El diagrama de topología muestra la **IP pública** en el nodo de internet: es la dirección a la
  que apuntan los clientes. El router no se dibuja (el NAT es invisible para nginx). La resuelve el
  core contra `api.ipify.org` (respaldo `ifconfig.me`, `icanhazip.com`), la cachea 10 min y la
  expone en `/api/system/network`; `GUAITA_PUBLIC_IP` la sobreescribe y admite nombre. Nunca bloquea
  una petición ni el arranque: si el sondeo falla, el nodo se queda sin esa línea.

- Componentes `S*` **portados tal cual** desde TransMule (mismo código GPL-3.0, misma API
  visual y mismas clases). Temas tron y sark primero; `florida` es propio (PortWatch VI).
- **Tema por defecto: `rustgrid-light`**. La primera visita no tiene preferencia guardada y el
  panel abre en la paleta clara de RustGrid; a partir de ahí manda `guaita-theme` en
  `localStorage`. `nuxt.config.ts` lleva un script inline que pone `data-theme` antes del primer
  pintado: sin él la SPA arranca sin variables `--s-*` y se ve sin estilos hasta hidratar.
- Sin SSR: `nuxt generate`. API en el mismo origen, sin CORS.
- Formularios con "añadir" en modal, tablas con acciones, menús contextuales.
- `SButton` renderiza `type="button"` por defecto (`nativeType`): dentro de un `<form>` hay que
  pasar `native-type="submit"` y dejar que dispare `@submit.prevent`; con `@click` además, el
  envío se ejecuta dos veces y **Enter no envía** porque el formulario no tiene botón de envío.
- **vue-tsc**: dentro de un `v-for`, un componente con atributos repartidos en varias líneas (o
  etiquetas muy largas) pierde el ámbito del bucle y `nuxi typecheck` falla con «Cannot find name».
  Si una fila lleva varios controles, extráela a un componente hijo y pásale el elemento como
  prop; el `v-for` queda con una etiqueta corta.
- **vue-tsc**: el bloque `<script setup>` va **antes** del `<template>`. Con el script detrás,
  `nuxi typecheck` genera `binding.value` sobre las refs y falla con «Property 'value' does not
  exist» en cada uso del template.
- **STable** usa `table-layout: fixed` y celdas `nowrap`: `minWidth` no reparte nada, hay que dar
  `width` explícito (o porcentaje) por columna; si una celda necesita dos líneas, el hijo debe
  poner `white-space: normal` y su propio truncado.

## Cuentas del panel

- La cuenta del panel es correo + contraseña argon2id; el segundo factor es TOTP y, opcional,
  una **passkey** (`webauthn-rs` 0.6, MPL-2.0). Una passkey sustituye contraseña y código:
  posesión del dispositivo más huella, cara o PIN. Contraseña y TOTP siguen siendo el respaldo.
- Una passkey **está atada al origen**: exige HTTPS y un nombre de dominio, y una IP nunca vale
  como RP ID. Por `http://<ip>:8090` solo se entra con contraseña; la misma cuenta tiene
  passkeys en `https://<nombre>` y en ningún otro sitio.
- El RP ID sale del `Host` de la petición más `X-Forwarded-Proto`, o de `GUAITA_PUBLIC_URL`
  cuando está puesto (fija el origen canónico). El navegador comprueba que el RP ID sea sufijo
  del origen de la página y aquí los dos salen del mismo `Host`, así que un `Host` falsificado
  solo produce una instancia que ningún navegador usa.
- Las ceremonias (reto, cuenta, caducidad) viven en memoria 5 minutos y sirven una vez, como
  las sesiones; la credencial (clave pública y contador) va a `auth.json` con la cuenta.

## Monitorización

- El log de tráfico es JSON (`log_format guaita escape=json`, campos `host`, `status`, `bytes`,
  `rt`, `ut`, `method`, `uri`, `ip`): una ruta con espacios o comillas no puede desplazar los
  campos. Las líneas del formato viejo (`host status bytes`) siguen contando en los totales.
- El panel **no** se registra: el `server` de administración lleva `access_log off`. Una página
  que se refresca sola no puede chartearse a sí misma.
- `stats.rs` pliega el log en **minutos densos**: un minuto sin tráfico es un `0`, nunca una
  recta entre la muestra anterior y la siguiente, y la serie termina en el minuto actual. Los
  "top" (rutas e IPs) viven solo en memoria, 60 minutos y 20 claves por minuto.
- Latencias con buckets fijos (1 ms … 10 s): `p50`/`p95` son el límite superior del bucket
  (aproximado) y el máximo es medido. El tiempo de upstream se suma cuando nginx reintenta.
- Conexiones: nginx publica `stub_status` en `nginx/status.sock` (Unix, sin puerto, solo el core
  puede abrirlo) y el core lo lee cada 5 s; si falla se conserva la última muestra y la página la
  marca como vieja. Esa `location` no cuenta como vhost en el recuento de `server{}` del apply.
- `/api/stats/history` alimenta el dashboard; `/api/stats/monitor?hours=&host=` la página
  **Monitorización** (series por minuto, refresco cada 5 s, pausa, filtro por host que afecta a
  todos los paneles). Además del tráfico: códigos exactos, protocolo HTTP, TLS, bytes recibidos,
  conexiones descartadas (`accepts - handled`) y resultado del upstream (petición atendida, error
  devuelto por el backend, 502/504 sin respuesta).
- Todo se guarda **por host y por minuto**; el total de un minuto es la suma de sus hosts. Un
  `Host:` inventado no crece el snapshot: pasados 64 hosts en el minuto, el resto va al cubo
  `*` (el panel lo rotula «otros»).

## Fondo

- El fondo del panel no es un color plano: `AmbientBackground.vue` (montado en `app.vue`) pinta
  **dos manchas** grandes desenfocadas (`filter: blur(26vmin) opacity(0.4)`) —una cálida abajo a
  la izquierda con el acento, otra fría arriba a la derecha con el info— y **una capa de grano**
  (ruido SVG fractal en mosaico de 500 px, desaturado, `mix-blend-mode: overlay`) dentro de la
  misma capa `fixed` a `z-index: 0`.
- El color de cada mancha es `color-mix(in srgb, var(--s-accent) 55%, var(--s-bg))`: al mezclar
  con el fondo del tema sale clara sobre los oscuros y profunda sobre los claros, sin un solo tono
  escrito a mano. Los cinco temas funcionan solos.
- El grano se queda **detrás del contenido**: los paneles y las tarjetas lo tapan y solo se ve en
  el fondo. No se sube a `z-index` alto: encima de las tarjetas y el texto ensucia la interfaz.
  Se regula con `--s-grain-opacity` (0.26 por defecto).
- **Nada anima**: las manchas son estáticas, así que el `blur` se rasteriza una vez.
- `.app` (layout) y `.auth` (login) van **transparentes** a propósito: cualquier bloque opaco
  encima de la capa ambiente la tapa. El color base lo pone `body`.
- **Sidebar y topbar comparten radio (12 px) y separación (8 px)**: `--sidebar-w` es
  8 + 252 + 8 = 268 px (colapsado 72 = 8 + 56 + 8) y el topbar lleva `margin: 8px 8px 0 0`, así
  que el borde derecho del sidebar y el izquierdo del topbar quedan a la misma distancia. Los dos
  con fondo propio (`--s-bg-sidebar`, `--s-bg-topbar`) y el mismo borde al 55 %.
- **El shell mide una pantalla y solo scrollea `.content`**: `.main` va `height: 100dvh;
  overflow: hidden` y `.content` (`flex: 1; min-height: 0; overflow-y: auto`) es el único
  contenedor con scroll. Así el topbar se pinta una vez y **no se mueve nunca**. Con
  `position: sticky` el bar saltaba sus 8 px de separación al empezar a scrollear, y con
  `top: 8px` el contenido asomaba por el hueco y había que taparlo. Como el scroll ya no es
  de la ventana, el layout devuelve `.content` a 0 al cambiar de ruta (`watch` en
  `route.fullPath`), o la página nueva abriría en el desplazamiento de la anterior.
- `html, body` usan `overflow-x: clip`, **no** `hidden`: `hidden` los convierte en
  contenedores de scroll y cualquier `position: sticky` de dentro se mide contra ellos.

## Acciones (reglas)

- El motor vive en `core/src/rules.rs`: reglas por atributos (se evalúan al recibir la petición),
  por comportamiento (se evalúan al recibir la respuesta y cuentan por IP, tipo fail2ban) y por
  DOM (reescriben el cuerpo de la respuesta).
- Se siembran reglas de serie en `/data/rules.json`: exploits comunes (el equivalente al «block
  common exploits» de Nginx Proxy Manager), fuerza bruta en login (3 fallos / 30 min → 1 h, con
  escalado) y escáneres conocidos en `dry_run`. Se editan y se desactivan; las de serie no se
  borran.
- Nombre y descripción de una regla son datos, no i18n: no se traducen en el panel y van en el
  idioma de quien la crea. Las de serie sí son texto de producto y se escriben en **inglés**;
  `BUILTIN_REV` hace que las instalaciones existentes adopten el texto nuevo al arrancar.
- Solo ven tráfico de hosts con `inspect: on`; en el resto nginx va directo al app.
- `dry_run` por regla; la allowlist (loopback y rangos privados) siempre gana; los bans viven en
  `/data/bans.json` con TTL escalado y tope diario.
- La página Acciones es una **biblioteca**. Una regla global (`host_id` vacío) no actúa hasta que
  el host la vincula: la pestaña Acciones del host edita sus `bindings` (en `/data/rules.json`),
  con parámetros propios sin poder cambiar el tipo de acción. Los hosts nuevos heredan las
  reglas de serie como vínculos activos; un host con la lista vacía ya se configuró a mano.
- Las reglas **DOM** (`ActionKind::Dom`) buscan una regex (`find`) en el cuerpo de la respuesta y
  sustituyen (`replace`, admite `$1`). Solo se aplican a respuestas de texto (`text/*`,
  `application/xhtml+xml`, javascript), sin comprimir y con tope de 1 MiB (8 MiB máximo); si el
  cuerpo lo supera se reenvía sin tocar. El `status` de una regla DOM es un filtro de respuestas,
  no la fase fail2ban. La reescritura ocurre en el core, así que el host necesita `inspect: on`.
- El editor de reglas va en dos pasos: primero **qué hace** (bloquear, responder, redirigir,
  banear, registrar o reescribir DOM) y después **cuándo**, con las condiciones a la vista y
  combinadas con AND. No son tipos excluyentes: «cierto User-Agent y status 200 → reescribir el
  DOM» se monta en el mismo formulario. Todas las opciones se ofrecen en el paso 1, sin menús
  de «más tipos». Los status solo aparecen donde el motor los lee: ban/log (fase respuesta,
  fail2ban) y DOM (filtro de qué respuestas se reescriben); bloquear, responder y redirigir no
  admiten regla de respuesta. En DOM la ruta es `when.path` y hace falta ruta o query: limita
  qué respuestas se reescriben (`.*` para todas).
- El simulador prueba una regla contra los flujos recientes sin tocar contadores ni bans.

## Bans

- Capas: core (siempre), nginx (`geo $guaita_blocked` + `/data/nginx/bans.map`, volcado en
  lote cada 5 s con tope de 8 recargas/min y `nginx -t` antes del `rename`), RouterOS
  address-list (REST con `timeout`), nftables opcional. Core y nginx están implementados;
  RouterOS y nftables, pendientes.
- El `if ($guaita_blocked) { return 403; }` va en cada `server{}` de host, **no** en el del
  panel: un ban no puede dejar sin administración al operador.
- `dry_run` por regla y global; evidencia por bloqueo (regla, puntuación, 5 peticiones).
- Allowlist siempre gana. Un ban manual cancela el automático.
- Reintentos acotados; nunca bucles infinitos de bloqueo.

## Git

- **No hacer `git add`/`commit`/`push` sin autorización explícita del usuario.** Confirmar
  antes de cada operación, aunque los cambios estén aprobados.

## Documentos

- `docs/INFORME.md` — análisis, arquitectura y decisiones.
- `docs/adr/` — decisiones con alternativas descartadas.
- `docs/plans/` — planes de implementación.
- `research/` — clones de referencia (gitignored, no se toca).
