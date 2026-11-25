# rewirust — Proxy inverso con panel, inspección de tráfico y anti-abuso

**Informe técnico y de producto** · 2026-11-25 · estado: propuesta para decisión

---

## 1. Resumen ejecutivo

**Qué se quiere construir.** Un reverse proxy autogestionado, desplegable en cualquier
entorno (contenedor RouterOS, Docker, systemd, OpenWrt, NAS, Raspberry Pi), con:

1. panel web para gestionar vhosts, certificados y upstreams (paridad funcional con
   Nginx Proxy Manager en lo esencial),
2. inspección del tráfico HTTP que atraviesa el proxy (cabeceras, cuerpos, WebSocket, gRPC,
   reglas de reescritura, replay) al estilo de wirust,
3. motor de bloqueo tipo fail2ban, con detección por comportamiento y aplicación del bloqueo
   en el propio proxy, en nftables o en el firewall del router.

**Hallazgo principal del análisis.** Hay una asimetría entre los dos proyectos de referencia:

| | wirust | nginx-proxy-manager |
|---|---|---|
| Dirección | proxy **directo** (CONNECT + MITM con CA local) | proxy **inverso** |
| Motor | Rust, binario estático único de 13,8–17 MB | Node 20 + nginx-full Debian + certbot + s6 |
| Huella | ~30–60 MB RSS con 512 MB de presupuesto de flujos | ~246 MB RSS medidos por terceros (v2.17) |
| Panel | UI embebida (vanilla JS, 3,6k LOC) + API JSON + SSE | React 19 + API Express |
| Lo valioso para nosotros | **todo el plano de inspección** (store de flujos, decodificación, reglas, replay, HAR, WS, gRPC, UI) | **el modelo de dominio y la UX** de gestión de vhosts/certs |
| Lo que NO sirve | no es proxy inverso: no enruta por Host/SNI ni gestiona certs reales | no inspecciona, no reescribe, no bloquea; y no cabe en un router |

Es decir: **wirust aporta el 80 % del motor que queremos y 0 % del enrutado que necesitamos;
NPM aporta el 100 % del enrutado conceptual y 0 % de la inspección.** Construir el producto
es, sobre todo, escribir el listener inverso y pegar las dos mitades.

**Recomendación.** Núcleo **Rust** (fork de wirust + listener inverso nuevo), con **nginx
opcional como frontal** en hosts con recursos (modo *sidecar*: nginx termina TLS y hace
`proxy_pass` a rewirust, que sigue viendo el HTTP completo y por tanto conserva inspección,
reescritura y bloqueo). En routers y dispositivos pequeños, modo *nativo*: rewirust es el
proxy. Nginx no se tira: se convierte en una pieza opcional y en un formato de exportación.

**Por qué no nginx como plano de datos único.** En nginx OSS la inspección de cuerpos en
vuelo exige njs/Lua; `ngx_http_mirror_module` **ignora las respuestas** del espejo (documentado),
no hay breakpoints, no se pueden parsear frames WebSocket ni decodificar gRPC, y el estado
por flujo se rompe entre workers. Y sobre todo: nada de eso cabe en un RouterOS de 128–256 MB.
Los detalles y la alternativa están en §5 y §8.

**Esfuerzo estimado** (una persona, dedicación parcial): MVP utilizable en **8–12 semanas**;
producto con anti-abuso y empaquetado RouterOS en **5–7 meses**. Fases y criterios de salida
en §18.

**Los tres riesgos que pueden cambiar el plan**: (a) licencia GPL-3.0 de wirust — un fork
obliga a GPL-3.0 en todo el producto (§17); (b) compilación estática para ARM de 32 bits
(armv7/armv5, cifrado en ensamblador) — hay que probarla antes de prometer RouterOS (§6.3, §19);
(c) el panel es el mayor coste de UI, no el proxy (§9, §18).

---

## 2. Alcance y entornos objetivo

**En alcance (v1):**

- Proxy inverso HTTP/1.1 y HTTP/2, TLS con SNI, enrutado por Host, WebSocket, HTTP→HTTPS.
- Certificados: ACME (HTTP-01, DNS-01), importados y autofirmados, renovación automática.
- Panel: vhosts, redirecciones, hosts muertos (404), streams TCP/UDP, listas de acceso,
  usuarios/permisos/2FA, auditoría, backups, snippets avanzados.
- Inspección: lista de flujos, detalle de petición/respuesta, cuerpos decodificados
  (gzip/deflate/br/zstd), WebSocket, gRPC/protobuf, búsqueda, HAR, replay.
- Acciones sobre el tráfico: bloquear, mapear local/remoto, reescribir cabeceras y cuerpos,
  cambiar estado, retardar/limitar, breakpoints, scripts sandbox.
- Anti-abuso: detección por reglas + contadores, bloqueo con TTL y escalado, allowlist,
  evidencias, aplicación en proxy / nftables / RouterOS address-list / export CrowdSec.
- Despliegue: binario estático multi-arch, imagen Docker multi-arch, paquete de importación
  RouterOS, unidad systemd, healthcheck y métricas Prometheus.

**Fuera de alcance (v1, explícito):** balanceo avanzado con health-checks activos y
sticky sessions (v2), caché de contenido tipo Varnish (nginx en modo sidecar lo cubre),
WAF con firmas ModSecurity/CRS (solo patrones de exploits + reglas propias en v1),
mTLS con CA propia (v2), cluster/HA con sincronización de estado (v3).

**Entornos objetivo, por orden de dificultad:**

| Entorno | Arquitectura | Notas |
|---|---|---|
| Docker / Podman (amd64, arm64) | x86_64, aarch64 | caso normal, imagen multi-arch |
| systemd (Debian/Ubuntu/Alpine) | x86_64, aarch64, armv7 | binario estático musl, sin dependencias |
| RouterOS container | armv7, armv5, arm64, x86 | restricciones fuertes, ver §6 |
| OpenWrt | mips, arm, aarch64 | binario estático; requiere ≥128 MB RAM libre |
| NAS (Synology/QNAP) | x86_64, aarch64 | Docker |

---

## 3. Análisis de wirust

Repositorio: `github.com/dec0iiyy/wirust` — v0.6.0, **GPL-3.0-only**, Rust 1.88+,
~33.500 LOC en `crates/proxy/src` + 3.600 LOC de UI embebida.

### 3.1 Qué es, exactamente

Un **proxy directo** (forward proxy) de depuración HTTPS, en un solo binario:

1. Escucha en `127.0.0.1:8080`, atiende `CONNECT host:port` y peticiones `http://` en forma
   absoluta.
2. En el `CONNECT`, **lee el ClientHello crudo** antes del handshake, calcula **JA4/JA3**,
   identifica el cliente TLS (`curl 8.7.1`, `Chrome 131`) y emite un certificado hoja firmado
   por su **CA local** (ECDSA P-256), cacheado por host.
3. Termina TLS con rustls, sirve HTTP/2 o HTTP/1.1 según ALPN, y reenvía al servidor real
   con verificación contra las raíces de Mozilla.
4. Cada intercambio se publica como evento en un bus; `FlowStore` lo guarda en un ring con
   dos topes (`--max-flows` y `--max-memory`, 512 MiB por defecto; cuerpos limitados a 1 MiB
   por petición/respuesta).
5. Cadena de interceptores: reglas TOML (block, status, map local/remoto, rewrite de
   cabeceras y cuerpos, delay, throttle), breakpoints (pausa y edición en vuelo), scripts
   Rhai sandbox (sin ficheros, red ni procesos; 250 ms y 1 M de operaciones por llamada,
   *fail open*).
6. Plano de control: API JSON + SSE + UI embebida con `include_bytes!`, autenticada por token
   de 128 bits, con comprobación de `Host`/`Origin`, CSP estricta y POST-only para cambios.
7. Extras: export/import HAR 1.2, replay y composición de peticiones, export a cURL/Python/
   fetch/OkHttp/URLSession/HTTPie/PowerShell, decodificación gRPC/protobuf sin `.proto`,
   captura de frames WebSocket (incluido `permessage-deflate`), servidor MCP de solo lectura,
   modo WireGuard experimental con HTTP/3 de cliente.

### 3.2 Arquitectura interna (lo que reutilizamos)

| Módulo | Nos sirve | Nota |
|---|---|---|
| `flow.rs`, `events.rs`, `memory.rs` | **tal cual** | esquema `Flow` v1 + bus + ring con presupuesto de bytes |
| `decode.rs`, `body.rs` | **tal cual** | gzip/deflate/br/zstd + `Tee` acotado (la clave para no romper el streaming) |
| `control.rs` | **tal cual, extendido** | listener del panel, token, SSE, estáticos, cabeceras de seguridad |
| `rules.rs`, `script.rs` | **tal cual** | motor de reglas y Rhai, con recarga por cambio de fichero |
| `replay.rs`, `har.rs`, `curl.rs`, `codegen.rs`, `query.rs` | **tal cual** | replay, HAR, export, lenguaje de búsqueda |
| `ws.rs`, `grpc.rs`, `protobuf.rs`, `schema.rs` | **tal cual** | parser de frames y decodificación sin esquema |
| `throttle.rs`, `summary.rs`, `intercept.rs` | **tal cual** | límites de ancho de banda, vista resumen, cadena de interceptores |
| `proxy.rs`, `hello.rs`, `ca.rs`, `certs.rs` | **parcial** | el listener y el MITM son de proxy directo; `forward`/pipeline sí se reaprovecha |
| `access.rs`, `pairing.rs`, `magic.rs`, `mobile.rs`, `adb.rs`, `sysproxy.rs`, `trust.rs` | **no** | específicos del caso "depurar un móvil/navegador" |
| `wireguard.rs` | **no en v1** | interesante a futuro para captura transparente |
| `ui/` | **sí, como base** | 14 ficheros, sin build step, ya incluye paneles de reglas/WS/gRPC/replay/scripts |

### 3.3 El desajuste fundamental: directo ≠ inverso

| Pieza | Proxy directo (wirust) | Proxy inverso (lo que necesitamos) |
|---|---|---|
| Quién inicia | el cliente elige destino (`CONNECT`) | el cliente ya viene a *nosotros* (SNI/Host) |
| Certificado | CA local, generado al vuelo por SNI | certificado **real** del dominio (ACME/importado) |
| Enrutado | 1 túnel = 1 host de destino | tabla Host/SNI → upstream, wildcards, prioridades |
| Upstream | conexión por túnel, sin pool | pool keep-alive, h2 reutilizado, timeouts por vhost |
| Fallo de certificado | `TLS-FAIL` y sigue | debe renovar, avisar y **no** romper el servicio |
| Extras del borde | — | HTTP→HTTPS, HSTS, static, límites, streams L4 |

Conclusión: **no hay que "adaptar" wirust, hay que añadirle un segundo modo**. El motor de
observación es agnóstico de cómo llegó la petición, así que un listener inverso que construya
el mismo `Exchange` y llame a la misma cadena de interceptores reaprovecha prácticamente todo.

### 3.4 Licencia

`GPL-3.0-only` en todo el workspace. Un fork, un binario derivado o incluso enlazar el crate
como dependencia convierte el producto en obra derivada: **el proyecto completo debe
publicarse bajo GPL-3.0**. Consecuencias:

- Válido si rewirust va a ser open source (coherente con el resto del stack: nginx BSD,
  NPM MIT, CrowdSec MIT, RouterOS propietario pero el contenedor es nuestro).
- **Incompatible** con un modelo de licencia dual, edición "pro" cerrada o venta de binarios
  sin código. Si eso está en el horizonte, la alternativa es reimplementar el motor
  (estimación: +6–9 meses) o construir sobre Pingora (Apache-2.0) con UI propia.
- La UI y los textos también son GPL: hay que mantener avisos y el fichero `NOTICE`.

**Decisión requerida antes de escribir código (§20, D1).**

---

## 4. Análisis de nginx-proxy-manager

Repositorio: `github.com/NginxProxyManager/nginx-proxy-manager` (rama `develop`, backend
2.0.0), **MIT**, ~28.500 LOC entre backend y frontend.

### 4.1 Composición real

- **Imagen**: `nginxproxymanager/nginx-full:certbot-node` (Debian) + **s6-overlay** con cuatro
  servicios (`prepare`, `nginx`, `backend`, `frontend`) + **certbot** + Node 20.
- **Backend**: Node ESM, Express 5, **knex + objection**, SQLite por defecto (MySQL/Postgres
  opcionales), `liquidjs` para renderizar plantillas de nginx, `bcrypt`, `jsonwebtoken`,
  `otplib` (2FA), logger propio.
- **Frontend**: React 19 + Vite + TanStack Query/Table + Tabler, i18n con FormatJS.
- **Generación de configuración** (`backend/internal/nginx.js`): `nginx -t` → borrar el
  `.conf` anterior → renderizar plantilla Liquid → `nginx -t` → si falla, marca el host
  `nginx_online: false` con el error y **elimina** el fichero → si pasa, `nginx -s reload`.
  Es el patrón correcto: **validar antes de aplicar y no dejar nunca config rota**.
- **Plantillas** (`backend/templates/`): `proxy_host`, `redirection_host`, `dead_host`,
  `stream`, más parciales (`_listen`, `_certificates`, `_hsts`, `_forced_ssl`, `_access`,
  `_exploits`).
- **Modelos**: `proxy_host`, `redirection_host`, `dead_host`, `stream`, `certificate`,
  `access_list` (+ `_auth`, `_client`), `user`, `user_permission`, `audit_log`, `setting`,
  `token`.
- **Certificados** (`internal/certificate.js`, 53 KB): Let's Encrypt vía **certbot**, HTTP-01
  y DNS-01 con ~90 proveedores, más importación de certs propios.

### 4.2 Qué copiamos y qué no

**Copiamos (con licencia MIT, atribución en `NOTICE`):**

- El **modelo de dominio** y sus relaciones: es exactamente el conjunto de entidades que
  necesita el panel.
- La **semántica de la generación de config**: test → escribir → test → reload/rollback.
- La **UX de formularios**: "añadir en modal", validación por campo, snippet avanzado por
  host, vista de logs por host (`proxy-host-{id}_access.log`).
- La lista de features de paridad: proxy, redirección, host muerto, stream, listas de acceso,
  usuarios/permisos, auditoría, backups.

**No copiamos:**

- El stack: Node + Debian + s6 + certbot son ~250 MB RSS y ~1 GB de imagen. Inviable en
  RouterOS y contradice el requisito "cualquier entorno".
- La generación de nginx por plantillas como **mecanismo principal** (§5.2): la sustituimos
  por un modelo de configuración en Rust, con exportación a nginx como característica.
- `fail2ban`: NPM **no lo incluye**. Solo tiene listas de acceso y un parcial de bloqueo de
  exploits (`_exploits.conf`: `/.git`, `/.env`, `wp-login.php`, etc.).

### 4.3 Lecciones del diseño de NPM

1. **SQLite por defecto es suficiente** para miles de vhosts y millones de eventos; no
   empecemos por Postgres.
2. **El panel es la superficie de ataque**: NPM arrastra CVEs por su panel expuesto en :81.
   Nuestro panel debe nacer cerrado: sin credenciales por defecto, allowlist, TLS, 2FA,
   rate-limit y auditoría.
3. **Los logs por host son una feature**, no un detalle: guardar `access`/`error` separados
   por vhost y ofrecer visor + descarga.
4. **Backup/restore de un solo fichero** (SQLite + certs + snippets) es lo que la gente usa
   de verdad para migrar.

---

## 5. Nginx como plano de datos: análisis honesto

### 5.1 Dónde nginx es insuperable

- TLS: sesiones, OCSP stapling, ciphers, HTTP/3, `ssl_preread` para L4.
- Servir estáticos y caché (`proxy_cache`, `open_file_cache`, `sendfile`, zero-copy).
- Módulos de borde ya resueltos: `limit_req`/`limit_conn`, `auth_request`, `map`, `geo`,
  `real_ip`, `sub_filter`, `gzip`/`brotli`.
- Ecosistema de configuración: millones de snippets, documentación y StackOverflow.
- **Desde 1.29** hay módulo ACME oficial (`ngx_http_acme_module`, HTTP-01, escrito en Rust)
  y el `nginx-module-njs` viene en la imagen oficial — ya no hace falta certbot ni OpenResty
  para lo básico.

### 5.2 Dónde nginx OSS no llega (y por qué importa aquí)

| Necesidad | Estado en nginx OSS |
|---|---|
| Copia de **cuerpos de respuesta** para inspección | `mirror` replica la petición y **descarta la respuesta** (documentado). `njs` (`js_body_filter`) puede, pero hay que bufferizar y reconstruir el flujo a mano. |
| Breakpoint "pausa esta petición y edítala" | Imposible sin Lua + mecanismo externo. |
| Reescritura de cuerpo JSON por clave | `sub_filter` (texto, un solo buffer) o `njs`/Lua. |
| Frames WebSocket | nginx los trata como bytes opacos; parsear frames exige Lua con estado por conexión. |
| Decodificar gRPC/protobuf | No. |
| Replay y export HAR con el par petición/respuesta completo | No hay almacén de flujos. |
| Fingerprint JA3/JA4 del cliente | No hay variables para ello en OSS (ni con `ssl_preread`). |
| Estado por flujo entre workers | Requiere `lua_shared_dict` o similar. |

Cada una de esas filas es un producto que ya existe y funciona en wirust, y varias son el
motivo por el que el proyecto existe.

### 5.3 La forma correcta de usar nginx: delante, no dentro

Si nginx termina TLS y hace `proxy_pass` a rewirust en loopback:

```
cliente ──TLS──▶ nginx :443 ──HTTP/1.1 keepalive──▶ rewirust :8080 ──▶ app
                 (ACME, static, cache,            (captura, reglas,
                  limit_req, HTTP/3)               breakpoints, ban)
```

rewirust sigue viendo **el HTTP completo** (método, ruta, cabeceras, cuerpo, respuesta), así
que conserva captura, reescritura, replay, HAR y bloqueo. Se pierde: fingerprint TLS del
cliente, detalle de frames h2/WS (nginx normaliza), y algo de latencia (un salto loopback,
~0,1–0,3 ms). Se gana: todo el arsenal de nginx y su rendimiento en estáticos/TLS.

Esto convierte la discusión "nginx vs proxy propio" en **"nginx delante o no"**, que es una
decisión por despliegue, no por arquitectura. Es la pieza que hace que el proyecto sea
defendible: no obliga a elegir.

---

## 6. Restricciones de MikroTik RouterOS (verificadas en la documentación oficial)

### 6.1 Lo que hay

- Paquete `container` en RouterOS v7. **Arquitecturas: arm, arm64, x86**. No hay MIPS, no
  hay PPC.
- Se puede importar un `tar.gz` de `docker save` o usar `remote-image` (pull desde registro,
  con `registry-url` configurable, credenciales desde 7.8).
- Red: `veth` + bridge + NAT (equivalente a bridge de Docker) o **modo "Layer2"**, que la
  documentación describe como equivalente a `--network host` con **todos los puertos
  expuestos**.
- Límites: `memory-high` (soft, throttling) y `memory-max` (hard, mata el proceso),
  `cpu-list`, `root-dir` en disco externo, `mountlists`, `start-on-boot`,
  `auto-restart-interval`, `logging=yes` (salida al log de RouterOS).
- El propio ejemplo oficial de MikroTik ejecuta **nginx** en un contenedor: la pieza web no
  es el problema.

### 6.2 Lo que duele

| Restricción | Consecuencia de diseño |
|---|---|
| **Solo arm/arm64/x86** | Multi-arch real: `linux/arm/v7`, `linux/arm64`, `linux/amd64`. Los MIPS quedan fuera (documentarlo). |
| hEX Refresh (EN7562CT) solo acepta **arm32v5** | Hay que producir un binario armv5; en Rust es *tier 3* (requiere `-Zbuild-std`), y `aws-lc-rs` compila ensamblador ARM. **Riesgo alto, spike obligatorio** (§19 R1). |
| 16 MB de flash en muchos equipos | Imagen y datos en USB/SATA; el binario debe ser pequeño (13–17 MB hoy) y el `root-dir` externo. |
| RAM 128–256 MB en la gama baja | Presupuesto objetivo: **≤40 MB RSS en reposo, ≤80 MB con store de flujos a 32 MiB**. Descartado cualquier runtime Node/Python. |
| Sin `iptables`/`nftables` utilizables | El bloqueo debe funcionar **en el proxy** (deny) y, si se quiere cortar en el borde, **empujando a RouterOS** vía API/address-list. |
| Sin docker-compose ni varios contenedores coordinados | **Un solo proceso** que haga proxy + panel + ACME + ban. No sidecars. |
| `device-mode` exige confirmación física (reset o cold reboot) | Documentar el flujo de instalación; no se puede automatizar desde cero. |
| Discos FAT32 no soportan bien permisos/rename atómico | Recomendar **ext4** en el USB; SQLite necesita escritura fiable. |
| Reloj: NTP del router | El contenedor hereda la hora del host; ACME y JWT dependen de ella. Comprobar en el arranque. |
| Volumen de tráfico | Un ARM a 800 MHz–1,4 GHz hace pocas decenas de handshakes TLS/s. Válido para casa/oficina pequeña, **no** para servir 100 Mbps de HTTPS. |

### 6.3 Matriz orientativa de hardware

| Equipo | CPU | RAM | ¿Viable? | Rol |
|---|---|---|---|---|
| hEX Refresh | EN7562CT (armv5) | 256 MB | con esfuerzo (armv5) | laboratorio, tráfico mínimo |
| hAP ax² / ax³ | ARM64 | 256 MB–1 GB | sí | casa, pocos vhosts |
| RB5009 | ARM64 1,4 GHz | 1 GB | **sí, objetivo dulce** | oficina pequeña |
| CCR2004 | ARM64 4 núcleos | 4 GB | sí | varios vhosts, tráfico medio |
| CHR / x86 | x86_64 | libre | sí | producción, nginx sidecar |

**Recomendación de mensaje**: "rewirust corre en RouterOS, pero para producción usa RB5009
o superior; en hEX es para laboratorio".

---

## 7. Requisitos

### 7.1 Funcionales (prioridad MoSCoW)

| ID | Requisito | P |
|---|---|---|
| RF-01 | Proxy inverso HTTP/1.1 + h2, TLS con SNI, enrutado por Host con wildcards | M |
| RF-02 | Panel: CRUD de proxy hosts (esquema, host, puerto, WS, HSTS, forzar SSL, snippet) | M |
| RF-03 | Certificados ACME HTTP-01 y DNS-01, renovación automática, aviso de fallo | M |
| RF-04 | Certificados importados y autofirmados | M |
| RF-05 | Redirecciones, hosts muertos (404/444), streams TCP/UDP | S |
| RF-06 | Listas de acceso (IP/CIDR + basic auth) por host | S |
| RF-07 | Usuarios, permisos, 2FA, auditoría, backup/restore en un fichero | M |
| RF-08 | Captura de flujos: cabeceras, cuerpos decodificados, tiempos, errores | M |
| RF-09 | Búsqueda y filtros (`host:`, `status:5xx`, `path:`, `ip:`) | S |
| RF-10 | Reglas: bloquear, mapear, reescribir, estado, delay, throttle | S |
| RF-11 | Breakpoints y replay | C |
| RF-12 | WebSocket (frames) y gRPC/protobuf en el visor | C |
| RF-13 | Anti-abuso: detección, bloqueo con TTL, escalado, allowlist, evidencias | M |
| RF-14 | Aplicación del bloqueo: proxy, nftables, RouterOS address-list, export CrowdSec | M |
| RF-15 | Modo sidecar nginx (ingesta desde un frontal) | S |
| RF-16 | Exportar configuración a nginx | C |
| RF-17 | Métricas Prometheus, healthz, logs JSON | S |

### 7.2 No funcionales

| ID | Requisito | Criterio de aceptación |
|---|---|---|
| RNF-01 | Un proceso, sin runtime externo | `ldd` vacío en Linux; arranca en Alpine/scratch |
| RNF-02 | Huella | ≤40 MB RSS reposo; ≤80 MB con 32 MiB de store; binario ≤25 MB |
| RNF-03 | Multi-arch | amd64, arm64, armv7, armv5; imagen multi-arch en un solo manifiesto |
| RNF-04 | Arranque | <1 s hasta servir; <200 ms el reload de un vhost |
| RNF-05 | Sin privilegios | corre como UID no-root; `CAP_NET_ADMIN` solo si se activa nftables |
| RNF-06 | Datos | todo en `/data`; rootfs de solo lectura soportado |
| RNF-07 | Resiliencia | si el panel falla, el proxy sigue sirviendo; si ACME falla, sirve el cert anterior |
| RNF-08 | Observabilidad | cada bloqueo con evidencia reproducible; nunca bloqueo silencioso |
| RNF-09 | Seguridad del panel | sin credenciales por defecto, token de setup de un solo uso, TLS, 2FA, rate-limit |
| RNF-10 | Rendimiento | ≥90 % del throughput de nginx en estáticos servidos por upstream (a medir, §16) |

---
## 8. Opciones de arquitectura

### A. Fork de wirust + listener inverso (Rust, un binario)

Se añade al crate un módulo `gateway/`: listener `:80/:443`, resolución de certificados por
SNI, tabla de vhosts, pool de upstreams, y se reutiliza todo el pipeline de observación.
El panel crece sobre `control.rs`. ACME con `instant-acme`/`rustls-acme`.

- **Pro**: máximo reaprovechamiento (store, decode, rules, replay, HAR, WS, gRPC, UI, modelo
  de seguridad del plano de control); un proceso; 13–20 MB de binario; cabe en RouterOS; sin
  build de frontend.
- **Contra**: GPL-3.0; hay que tocar `proxy.rs` (privado) para extraer el pipeline; se
  mantiene un fork (divergencia con upstream); no hay `nginx.conf` compatible.
- **Esfuerzo MVP**: 8–12 semanas.

### B. nginx como plano de datos + panel nuevo + colector njs

nginx sirve, el panel genera config, y un colector recibe copias de cuerpos vía `js_body_filter`
y logs vía syslog/HTTP.

- **Pro**: rendimiento y ecosistema nginx; config portable; se reutiliza el modelo de NPM.
- **Contra**: 2–3 procesos (nginx + colector + panel); `njs` obliga a bufferizar y rompe el
  streaming si no se hace con cuidado; sin breakpoints, sin frames WS, sin gRPC, sin JA3/JA4;
  huella 100–200 MB → **no cabe en RouterOS**; correlación petición/respuesta entre workers
  frágil.
- **Esfuerzo MVP**: 10–14 semanas y con menos features.

### C. Caddy como plano de datos + módulo de captura en Go

Caddy es un binario Go, ACME integrado, API de administración JSON (ideal para un panel) y
permite módulos que se meten en el pipeline HTTP y copian cuerpos.

- **Pro**: un binario, ACME resuelto, HTTP/3, API admin pensada para automatización, MIT.
- **Contra**: todo el motor de inspección hay que escribirlo (store, decode, reglas, replay,
  UI, WS, gRPC) — es el 80 % del trabajo de wirust; Go + UI React sube la huella a 60–100 MB;
  no hay nada que reutilizar del análisis.
- **Esfuerzo MVP**: 6–9 meses.

### D. Producto "de host": docker-compose con nginx + NPM + sidecar

Rápido de montar, pero no cumple el requisito "cualquier entorno" y no unifica nada.

### Matriz de decisión

Pesos: encaje con el objetivo (30), reaprovechamiento (20), huella/RouterOS (20), esfuerzo (15),
riesgo/licencia (15).

| Criterio | A | B | C | D |
|---|---|---|---|---|
| Encaje (inspección + panel + ban) | 5 | 3 | 4 | 2 |
| Reaprovechamiento | 5 | 3 | 2 | 4 |
| Huella / RouterOS | 5 | 1 | 3 | 1 |
| Esfuerzo | 4 | 3 | 2 | 4 |
| Riesgo / licencia | 3 | 4 | 4 | 4 |
| **Total ponderado** | **4,60** | **2,75** | **3,10** | **2,75** |

### Recomendación

**Opción A, con la puerta abierta a nginx (modo sidecar) desde el día uno.** Formalmente:

1. Núcleo Rust fork de wirust, modo `reverse` nativo.
2. `--ingest-from <cidr>`: acepta tráfico HTTP ya desterminado por un nginx frontal, confiando
   solo en esas IPs y leyendo `X-Forwarded-For`/`X-Forwarded-Proto`. Eso habilita el modo
   sidecar sin escribir dos productos.
3. Exportador de configuración nginx (vhost → `server{}` + `location{}`) para quien quiera
   migrar o montar el frontal.

La decisión queda registrada en `docs/adr/0001-plano-de-datos.md`.

---

## 9. Arquitectura propuesta

```
                         ┌─────────────────────────── rewirust (un proceso) ───────────────────────────┐
   :80  ────────────────▶│ HTTP listener ──▶ redirect/HSTS/ACME-01 ──┐                                │
   :443 ───TLS(SNI)─────▶│ TLS listener (rustls, cert resolver)      │                                │
                         │      │                                    ▼                                │
                         │      │                             ┌─────────────┐                          │
                         │      └────────────────────────────▶│  router     │ Host/SNI → vhost        │
                         │                                    └──────┬──────┘                          │
                         │                                           ▼                               │
                         │   ┌──────────────┐   ┌──────────────┐  ┌──────────────┐  ┌─────────────┐   │
                         │   │ access lists │──▶│ interceptors │─▶│ proxy/pool   │─▶│  upstream   │   │
                         │   └──────────────┘   │ rules/scripts│  │ h1/h2/WS     │  └─────────────┘   │
                         │          ▲           │ breakpoints  │  └──────┬───────┘                    │
                         │          │           └──────────────┘         │ Tee (bounded)              │
                         │   ┌──────┴───────┐                            ▼                            │
                         │   │ ban engine   │◀──── events ──────  FlowStore (ring + presupuesto)     │
                         │   │ detectores   │                            │                            │
                         │   │ blocklist    │                            ▼                            │
                         │   └──┬────┬──────┘                    ┌───────────────┐                    │
                         │      │    │                           │ control plane │                    │
                         │      │    │                           │ API + SSE + UI│                    │
                         │      │    │                           └───────────────┘                    │
                         │      │    └──▶ nftables / RouterOS API / CrowdSec LAPI                    │
                         └──────┼─────────────────────────────────────────────────────────────────────┘
                                └──▶ deny en proxy (siempre disponible)
```

### 9.1 Componentes nuevos

| Componente | Responsabilidad | Reusa |
|---|---|---|
| `gateway/listener.rs` | aceptar :80/:443, ALPN, timeouts, límites | `idle.rs`, `body.rs` |
| `gateway/router.rs` | tabla de vhosts (exacto, wildcard `*.`, comodín final), prioridad, 404/redirect | — |
| `gateway/tls.rs` | resolver de certificados por SNI con swap atómico (`arc-swap`) | `certs.rs` como referencia |
| `gateway/upstream.rs` | pool keep-alive, h1/h2, TLS al upstream (verify/insecure/skip), timeouts | `upstream_proxy.rs` |
| `gateway/pipeline.rs` | extracción del `forward` actual a función reutilizable que construye el `Exchange` | `proxy.rs` (refactor) |
| `store/` | SQLite: vhosts, certs, usuarios, bans, settings; migraciones embebidas | — |
| `panel/` | rutas REST del panel + auth/sesión/2FA/auditoría | `control.rs` |
| `acme/` | órdenes ACME, retos HTTP-01/DNS-01, renovación, avisos | — |
| `ban/` | detectores, contadores, blocklist, escalado, evidencias | `events.rs`, `query.rs` |
| `ban/apply/` | adaptadores: proxy, nftables, RouterOS REST, CrowdSec, webhook | — |
| `ingest.rs` | modo sidecar: confianza por CIDR + cabeceras `X-Forwarded-*` | — |

### 9.2 Flujo de una petición (modo nativo)

1. `listener` acepta, negocia ALPN, resuelve certificado por SNI (de la tabla, ya en memoria).
2. `router` elige vhost por Host (con `:port` normalizado, IDN a punycode, wildcard).
3. Se aplican listas de acceso → 403/401 antes de tocar el upstream.
4. `ban` comprueba blocklist (O(1) por IP) → 403 con `Retry-After`.
5. Se construye el `Exchange` con `flow_id` y se publica `Started` (igual que wirust).
6. Cadena de interceptores (reglas TOML del panel + scripts): puede responder localmente,
   mapear, reescribir, retardar o pausar (breakpoint).
7. Se toma conexión del pool (o se abre), se reenvía con cabeceras normalizadas
   (`X-Forwarded-For/Proto/Host`, `Connection`, hop-by-hop fuera).
8. La respuesta se copia al cliente con `Tee` acotado; al terminar se publica `Completed`.
9. `ban` consume el evento (status, latencia, tamaño) y actualiza contadores.

Coste cuando no hay interceptores ni captura: un `is_empty()` y un `Tee` que solo cuenta bytes
— el mismo diseño que ya usa wirust.

### 9.3 Modos de despliegue

| Modo | Quién termina TLS | Inspección | Uso |
|---|---|---|---|
| `native` | rewirust | completa (incl. JA3/JA4 de cliente) | RouterOS, Docker simple, systemd |
| `sidecar` | nginx | HTTP completo; sin fingerprint TLS | producción con nginx, estáticos, HTTP/3 |
| `inspect-only` | otro | recibe tráfico ya desterminado, sin gestionar certs | auditar un proxy existente |

---

## 10. Modelo de datos (SQLite)

```sql
-- vhosts
CREATE TABLE proxy_host (
  id INTEGER PRIMARY KEY,
  domains TEXT NOT NULL,              -- JSON array: ["a.com","*.a.com"]
  forward_scheme TEXT NOT NULL,       -- http | https
  forward_host TEXT NOT NULL,
  forward_port INTEGER NOT NULL,
  ssl_forced INTEGER DEFAULT 1,
  http2 INTEGER DEFAULT 1,
  hsts INTEGER DEFAULT 0,
  allow_websocket INTEGER DEFAULT 1,
  certificate_id INTEGER REFERENCES certificate(id),
  access_list_id INTEGER REFERENCES access_list(id),
  client_max_body INTEGER,            -- bytes, NULL = sin límite
  advanced TEXT,                      -- snippet libre, validado
  enabled INTEGER DEFAULT 1,
  meta TEXT,                          -- estado runtime, último error
  created_on, modified_on
);

CREATE TABLE certificate (
  id INTEGER PRIMARY KEY,
  provider TEXT NOT NULL,             -- acme_http | acme_dns | uploaded | selfsigned
  domains TEXT NOT NULL,
  dns_provider TEXT, dns_credentials TEXT,   -- cifrado en reposo
  expires_on, last_renewed_on, renew_error TEXT, renew_attempts INTEGER DEFAULT 0
);

CREATE TABLE access_list ( id INTEGER PRIMARY KEY, name TEXT, satisfy TEXT, items TEXT );
CREATE TABLE user ( id INTEGER PRIMARY KEY, email TEXT UNIQUE, password_hash TEXT,
                    totp_secret TEXT, role TEXT, enabled INTEGER );
CREATE TABLE ban_event (
  id INTEGER PRIMARY KEY, ip TEXT, host TEXT, rule TEXT, score REAL,
  first_seen, last_seen, requests INTEGER, evidence TEXT,   -- JSON: 5 peticiones de muestra
  action TEXT, ttl_seconds INTEGER, applied_by TEXT          -- proxy|nftables|routeros|crowdsec
);
CREATE TABLE blocklist ( ip TEXT PRIMARY KEY, until, reason TEXT, source TEXT, hits INTEGER );
CREATE TABLE setting ( key TEXT PRIMARY KEY, value TEXT );
CREATE TABLE audit_log ( id INTEGER PRIMARY KEY, ts, user_id, action, object, detail );
```

Reglas de diseño:

- **Nunca** guardar cuerpos en SQLite: viven en memoria (ring) y, si se quiere persistencia,
  en ficheros HAR rotados en `/data/flows`.
- `blocklist` es la vista rápida; `ban_event` es la evidencia. Purgar eventos >30 días.
- Migraciones embebidas (`include_str!`) y versionadas; `PRAGMA journal_mode=WAL`.

---

## 11. API del plano de control (esbozo)

Reusa el modelo de seguridad de `control.rs`: token/sesión, `Host`/`Origin` validados,
POST para mutaciones, CSP estricta.

```
POST   /api/setup                      (solo una vez, token de un solo uso)
POST   /api/auth/login                 {email,password,totp} → cookie de sesión
GET    /api/hosts                      lista
POST   /api/hosts                      crear (valida dominios, upstream, cert)
PATCH  /api/hosts/:id                  editar (reload atómico del vhost)
DELETE /api/hosts/:id
POST   /api/hosts/:id/enable|disable
GET    /api/hosts/:id/logs?type=access|error&lines=200
GET    /api/certificates               estado, caducidad, último error
POST   /api/certificates               solicitar ACME / subir
POST   /api/certificates/:id/renew
GET    /api/flows?...                  (compatible wirust: host/method/status/q/limit/after)
GET    /api/flows/:id
GET    /api/events                     SSE
GET    /api/bans  POST /api/bans  DELETE /api/bans/:ip
GET    /api/rules POST /api/rules      (TOML validado)
GET    /api/settings PATCH /api/settings
GET    /api/audit
GET    /api/backup                     zip: sqlite + certs + snippets
GET    /metrics                        Prometheus
GET    /healthz  /readyz
```

Versionado: `/api/v1` congelado; el panel usa `v1`. Los endpoints de wirust se mantienen para
no romper su UI.

---

## 12. Anti-abuso (sustituto de fail2ban)

### 12.1 Por qué no fail2ban

fail2ban es Python + expresiones regulares sobre ficheros de log + acciones sobre
`iptables`/`nftables`. En nuestro contexto: (a) no hay iptables en RouterOS; (b) parsear
texto cuando ya tenemos eventos estructurados es un retroceso; (c) no puede ver cuerpos ni
puntuación por comportamiento. Pero **sí mantenemos compatibilidad**: escribimos access log
en formato combinado (para fail2ban/CrowdSec/goaccess) además del JSON interno.

### 12.2 Diseño

**Entradas**: cada `FlowEvent::Completed` (IP, host, método, ruta, status, bytes, duración),
fallos de auth del panel, errores de upstream, y (opcional) logs de auth básica.

**Detectores** (cada uno aporta puntos con ventana y decaimiento):

| Detector | Señal | Puntos por defecto |
|---|---|---|
| `rate` | >N req/s por IP+host (token bucket) | 1 por exceso |
| `error_burst` | >M 4xx/5xx en T s (excluye 401 de basic auth legítimo) | 2 |
| `probe_paths` | rutas tipo `/.env`, `/.git/config`, `/wp-login.php`, `/phpmyadmin`, `/actuator` | 5 |
| `exploit_patterns` | query/UA con `union select`, `../`, `<script`, `$()` | 8 |
| `bad_ua` | UA vacío, `sqlmap`, `nikto`, `masscan`, `python-requests` contra HTML | 3 |
| `auth_failures` | >K fallos 401 en T s por IP | 6 |
| `concurrency` | >C conexiones simultáneas por IP | 4 |
| `upstream_abuse` | muchos 502/504 originados por el cliente | 2 |

**Decisión**: suma de puntos con decaimiento exponencial (vida media 10 min). Umbral
`observe` 5, `throttle` 15 (>429 + `Retry-After`), `ban` 30.

**Escalado**: 1.ª vez 1 h, 2.ª 6 h, 3.ª 24 h, 4.ª+ 7 d, con reset tras 7 días limpios.
Máximo de bloqueos por IP: 3/día (respeta tu preferencia de reintentos acotados).

**Allowlist** (siempre gana): loopback, RFC1918 configurable, IPs de administración, rangos
de health-checks, ASNs/nombres de bots legítimos verificados, y la IP del nginx frontal en
modo sidecar.

**Aplicación** (adaptadores enchufables):

1. **`proxy`** (siempre): consulta de blocklist O(1) por IP → `403` (o `444`: cerrar sin
   respuesta, configurable). Funciona en cualquier entorno.
2. **`nftables`** (host con `CAP_NET_ADMIN`): set `rewirust_block` con `timeout`, regla en
   `input`/`forward`. Corta antes de llegar al proceso.
3. **`routeros`**: `PUT /rest/ip/firewall/address-list` con `list=rewirust-block` y
   `timeout=1h`, y una regla `drop` en `input` del router. **Ventaja clave**: el bloqueo se
   hace en el firewall del router, a velocidad de línea, y las entradas con `timeout` expiran
   solas. Requiere habilitar `www-ssl` o `rest` en la interfaz del bridge de contenedores y un
   usuario API con permisos mínimos (`api,rest-api,read,write,policy`).
4. **`crowdsec`**: empujar decisiones a una LAPI existente (`POST /v1/alerts`) o consumir sus
   listas. No lo convertimos en dependencia; es interoperabilidad.
5. **`webhook`/`ntfy`/`mail`**: notificación, no bloqueo.

**Seguridad del propio motor**:

- `dry-run` global y por regla: registra lo que bloquearía sin bloquear (imprescindible en la
  primera semana en producción).
- Toda decisión guarda **evidencia**: regla, puntuación, y 5 peticiones de muestra (método,
  ruta, UA, status).
- Prohibido bloquear: loopback, la IP del panel, la IP del frontal nginx, y (por defecto)
  rangos privados.
- Un bloqueo **manual** cancela el automático para esa IP y no se sobrescribe hasta que expire
  o se elimine (coincide con tu preferencia de control manual).
- Límite duro de memoria: N IPs en seguimiento (LRU, 100k por defecto ≈ 12 MB).

---

## 13. ACME y certificados

- **HTTP-01** por defecto: `/.well-known/acme-challenge/` servido por el listener :80, antes
  de cualquier vhost; en RouterOS requiere `dst-nat` de :80 al contenedor.
- **DNS-01**: necesario para wildcards y para redes con CGNAT/IP dinámica. Proveedores
  nativos en v1: Cloudflare, deSEC, Hetzner, OVH, Route53. Resto: integración opcional con
  `lego` (binario Go estático de ~15 MB) dentro de la imagen Docker, invocado como proceso;
  no en el paquete RouterOS (ahí solo los nativos).
- **TLS-ALPN-01**: opcional; ya tenemos :443 y rustls con ALPN, útil cuando :80 está cerrado.
- Renovación a los 30 días de caducidad, con reintentos acotados (3 intentos/día, 3 días) y
  **aviso claro** en el panel + webhook; nunca se sustituye el certificado en uso hasta que el
  nuevo esté validado (swap atómico). Si falla todo, se sirve el anterior y se marca el vhost.
- Claves ECDSA P-256 por defecto (más rápidas en ARM), RSA-2048 configurable por
  compatibilidad.
- Certificados y claves en `/data/certs/<id>/`, permisos 0600, y **nunca** en la base de datos.

---

## 14. Seguridad del panel

| Control | Implementación |
|---|---|
| Sin credenciales por defecto | primer arranque imprime un token de setup de un solo uso en el log |
| Sesión | cookie `HttpOnly`, `SameSite=Strict`, `Secure`, rotación en login, expiración absoluta 12 h |
| Contraseñas | argon2id |
| 2FA | TOTP obligatorio opcional por usuario, códigos de recuperación |
| Rate-limit | 5 intentos/5 min por IP+cuenta, backoff exponencial, bloqueo temporal |
| Aislamiento | escucha en puerto propio; allowlist por CIDR; TLS propio o detrás de nginx |
| CSRF | doble submit token + `Origin`/`Host` validados (herencia de `control.rs`) |
| Cabeceras | CSP estricta, `nosniff`, `no-referrer`, `X-Frame-Options: DENY`, HSTS |
| Auditoría | toda mutación con usuario, IP, objeto y diff |
| Compatibilidad | nada de `Access-Control-Allow-*`; API solo con sesión/token |

---

## 15. Empaquetado y despliegue

### 15.1 Artefactos

| Artefacto | Contenido |
|---|---|
| `rewirust-linux-amd64` / `-arm64` / `-armv7` / `-armv5` | binario estático musl |
| `ghcr.io/jo3l/rewirust:latest` | multi-arch (amd64, arm64, armv7), `FROM scratch`, binario + CA bundle |
| `rewirust-routeros-arm64.tar.gz` etc. | `docker save` para `container/add file=...` |
| `rewirust.service` | systemd, `DynamicUser` opcional, hardening |
| `install.rsc` | script RouterOS de ejemplo (veth, bridge, dst-nat, mounts) |

### 15.2 RouterOS: secuencia tipo

```routeros
/system/device-mode/update container=yes     # requiere reset físico
/container/config/set registry-url=https://registry-1.docker.io tmpdir=disk1/tmp
/interface/veth/add name=veth-rw address=172.18.0.2/24 gateway=172.18.0.1
/interface/bridge/add name=containers
/ip/address/add address=172.18.0.1/24 interface=containers
/interface/bridge/port/add bridge=containers interface=veth-rw
/ip/firewall/nat/add chain=srcnat action=masquerade src-address=172.18.0.0/24
/container/mounts/add list=MOUNT_RW src=disk1/rewirust dst=/data
/container/envs/add list=ENV_RW key=RW_LOG_LEVEL value=info
/container/add remote-image=ghcr.io/jo3l/rewirust:latest interface=veth-rw \
    root-dir=disk1/images/rewirust mountlists=MOUNT_RW envlist=ENV_RW \
    name=rewirust start-on-boot=yes logging=yes memory-high=96M
/ip/firewall/nat/add chain=dstnat protocol=tcp dst-port=80,443 action=dst-nat \
    to-addresses=172.18.0.2
/container/start rewirust
```

Comprobaciones obligatorias antes de dar por bueno el soporte:

- `container/print` → `status=running` y arranque tras reboot.
- RAM real con 10 vhosts y 1.000 flujos.
- `dst-nat` de :80 para el reto ACME.
- Persistencia en `/data` tras `container/stop` y reboot.
- Reloj correcto (`/system/ntp/client`).

### 15.3 Docker / systemd

```yaml
services:
  rewirust:
    image: ghcr.io/jo3l/rewirust:latest
    network_mode: host            # o ports 80/443 + puerto de panel
    volumes: [ "./data:/data" ]
    environment: [ "RW_ADMIN_ALLOW=192.168.0.0/16" ]
    read_only: true
    tmpfs: [ "/tmp" ]
    cap_drop: [ "ALL" ]
    healthcheck:
      test: [ "CMD", "/rewirust", "healthcheck" ]
```

---

## 16. Rendimiento: qué esperar y qué medir

No hay números que valgan sin medirlos en el hardware objetivo, y no voy a inventarlos. Lo que
sí debe fijarse como **criterio de aceptación medible**:

| Escenario | Métrica | Objetivo |
|---|---|---|
| Proxy puro (1 KB de respuesta, keep-alive) | req/s y p99 | ≥ 90 % de nginx en el mismo host |
| TLS handshake ECDSA P-256 | handshakes/s por núcleo | ≥ 80 % de nginx |
| Cuerpo grande (10 MB) con captura activa | throughput | ≥ 85 % de la línea, sin picos de RSS |
| Store a 32 MiB con 1.000 flujos | RSS | ≤ 80 MB |
| Panel con 500 vhosts | tiempo de reload | ≤ 200 ms |
| Router ARM64 (RB5009) | req/s con 4 vhosts | documentar el número real, sin promesas |

Metodología: `wrk`/`h2load` contra upstream local, mismo host, 3 repeticiones, CPU pinneada,
y comparación con nginx 1.29 (misma config, TLS también). Resultado en
`docs/bench/AAAA-MM-DD.md`, con el hardware y las versiones.

Advertencia honesta: superar a nginx en **servir estáticos** no es el objetivo ni es probable;
el objetivo es un coste por petición bajo en el camino con inspección, que es donde nginx OSS
no compite.

---

## 17. Licencia y nombre

### Licencia

- Fork de wirust ⇒ **GPL-3.0-only** para todo el producto. Hay que:
  - mantener `LICENSE`, `NOTICE` y los avisos de copyright de wirust y de las dependencias;
  - publicar el código (incluida la UI) y las modificaciones;
  - no mezclar código incompatible (nada de componentes propietarios enlazados).
- NPM es MIT: se puede reutilizar su modelo de datos/plantillas citando autoría.
- CrowdSec y nginx son MIT/BSD: sin problema.
- **Si en algún momento se quiere edición comercial o licencia dual, este plan no sirve**:
  habría que reimplementar el motor (Opción C) desde el principio.

### Nombre

`rewirust` funciona como nombre de trabajo, pero tiene dos problemas: (a) sugiere "fork de
wirust" y puede confundir sobre el proyecto original; (b) mezcla "reverse" + "wirust" sin
decir qué hace. Criterios: corto, pronunciable en español e inglés, libre en crates.io /
Docker Hub / GitHub, y que no empiece por "nginx".

Candidatos (disponibilidad **no verificada** todavía — crates.io bloqueó la consulta):

| Nombre | Idea | Riesgo |
|---|---|---|
| **Portcullis** | la reja del castillo: deja pasar lo bueno, bloquea lo malo | largo para CLI |
| **Gatewatch** | vigilancia del borde | genérico |
| **Tollgate** | peaje + inspección | connotación negativa |
| **Rewirust** | continuidad con el nombre actual | confusión con wirust |
| **Wirust Edge** | deja claro que es el borde de wirust | sugiere dependencia |

Recomendación: decidir el nombre **antes** de publicar la primera imagen y el primer crate
(renombrar después rompe rutas de datos y usuarios). Si el proyecto se queda como fork
declarado, `rewirust` es correcto y honesto.

---

## 18. Roadmap por fases

| Fase | Contenido | Duración | Criterio de salida |
|---|---|---|---|
| **F0 — Spikes** | (1) listener inverso mínimo sobre wirust; (2) build musl armv7/armv5; (3) contenedor en RouterOS real con dst-nat y medición de RAM; (4) nginx sidecar reenviando a rewirust y captura funcionando | 2 sem | los 4 criterios medidos; decisión del plano de datos confirmada o revisada |
| **F1 — Núcleo** | vhosts, TLS por SNI, pool de upstreams, HTTP→HTTPS, WS, 404/redirect, config persistida, reload atómico, healthz/métricas | 3 sem | sirve 10 vhosts con certs importados; tests de integración verdes; 0 fugas en 24 h |
| **F2 — Panel** | auth+2FA, CRUD de hosts/certs/listas, logs por host, auditoría, backup/restore, UI | 4 sem | un usuario que no conoce nginx monta 3 vhosts con TLS en <10 min |
| **F3 — ACME** | HTTP-01, DNS-01 (4 proveedores), renovación, avisos, TLS-ALPN opcional | 2 sem | 3 dominios reales renovando solos; fallo de red simulado no rompe el servicio |
| **F4 — Inspección** | captura en el camino inverso, visor de flujos, reglas del panel, breakpoints, replay, HAR, WS/gRPC | 4 sem | paridad con wirust en modo directo, salvo fingerprint de cliente |
| **F5 — Anti-abuso** | detectores, blocklist, escalado, evidencias, adaptadores proxy/nftables/RouterOS/CrowdSec, dry-run | 3 sem | un escaneo real (nikto/nuclei) queda bloqueado y documentado; 0 falsos positivos en tráfico normal de 7 días |
| **F6 — Empaquetado** | multi-arch, imagen scratch, tar para RouterOS, systemd, `install.rsc`, benchmarks | 2 sem | instalación reproducible en RouterOS, Docker y systemd; números publicados |
| **F7 — Sidecar/nginx** | ingesta desde frontal, `real_ip`, export de config nginx | 2 sem | nginx delante + rewirust detrás con captura y bloqueo equivalentes |

Total: **~22 semanas** de trabajo efectivo, más margen por imprevistos (25–30 %).

---

## 19. Riesgos

| # | Riesgo | Prob. | Impacto | Mitigación |
|---|---|---|---|---|
| R1 | `aws-lc-rs`/musl no compila para armv5 (hEX Refresh) | alta | medio | spike F0; si falla, usar `ring` como proveedor rustls o descartar armv5 y documentarlo |
| R2 | El fork diverge de upstream y se hace inmantenible | media | alto | tocar lo mínimo: extraer el pipeline y añadir módulos; enviar PRs upstream de las abstracciones |
| R3 | Licencia GPL bloquea un plan comercial futuro | media | alto | decidir D1 antes de codificar |
| R4 | RAM insuficiente en routers pequeños con store activo | media | medio | store pequeño por defecto en RouterOS (8 MiB), captura selectiva por vhost |
| R5 | ACME detrás de CGNAT/IP dinámica | alta | medio | DNS-01 como camino recomendado; avisos claros |
| R6 | Falsos positivos del motor de ban | media | alto | dry-run obligatorio, umbrales conservadores, allowlist, evidencia por bloqueo |
| R7 | El panel se convierte en el mayor coste | alta | medio | reutilizar la UI de wirust para inspección; panel mínimo en F2, crecer después |
| R8 | Rendimiento insuficiente en ARM de gama baja | media | medio | benchmarks por hardware; mensaje claro de requisitos mínimos |
| R9 | RouterOS cambia el soporte de contenedores | baja | alto | mantener también imagen Docker estándar; no depender de APIs no documentadas |
| R10 | TLS en el router expone claves si se compromete | baja | alto | claves 0600 en `/data`, sin exportarlas por la API, backups cifrados |

---

## 20. Decisiones abiertas (necesito tu respuesta)

| # | Decisión | Opciones | Recomendación |
|---|---|---|---|
| D1 | Licencia | GPL-3.0 (fork) / reimplementar para MIT-Apache | GPL-3.0 si es open source; si hay plan comercial, decidirlo ahora |
| D2 | Nombre | rewirust / Portcullis / otro | decidir antes de publicar artefactos |
| D3 | UI del panel | extender vanilla JS de wirust / Vue 3 + Vite / React | extender la de wirust en F2 (cero build); evaluar Vue si el panel pasa de ~10 pantallas |
| D4 | Persistencia | SQLite embebido / ficheros TOML+YAML | SQLite (WAL) + export/import TOML para GitOps |
| D5 | Alcance v1 de streams L4 | incluido / v2 | v2 (el 90 % del valor está en HTTP) |
| D6 | Hardware mínimo oficial | hEX / RB5009 | anunciar RB5009 como mínimo recomendado, hEX como laboratorio |

---

## 21. Anexos

### 21.1 Referencias

- wirust: `https://github.com/dec0iiyy/wirust` — `docs/architecture.md`, `docs/design.md`,
  `docs/rules.md`, `docs/options.md`, `docs/interchange.md`.
- Nginx Proxy Manager: `https://github.com/NginxProxyManager/nginx-proxy-manager` —
  `backend/internal/nginx.js`, `backend/templates/`, `docker/Dockerfile`.
- nginx `mirror`: `https://nginx.org/en/docs/http/ngx_http_mirror_module.html`
  ("Responses to mirror subrequests are ignored").
- nginx ACME nativo: `https://nginx.org/en/docs/http/ngx_http_acme_module.html`
  (HTTP-01 únicamente).
- RouterOS container: `https://help.mikrotik.com/docs/spaces/ROS/pages/84901929/Container`
  (arm/arm64/x86, `device-mode`, `memory-high`, modo Layer2, ejemplo con nginx).
- RouterOS REST API: `https://manual.mikrotik.com/docs/developer-guides/rest-api/`.
- RouterOS address-list y `timeout`: `https://help.mikrotik.com/docs/spaces/ROS/pages/130220135/Address-lists`.
- CrowdSec bouncer para RouterOS: `https://app.crowdsec.net/hub/author/jmrplens/remediation-components/cs-routeros-bouncer`.

### 21.2 Cifras usadas y su origen

| Dato | Valor | Origen |
|---|---|---|
| Tamaño de wirust | 13,8 MB (aarch64 musl), 17,0 MB (x86_64 musl) | assets del release v0.6.0 (medido) |
| LOC wirust | ~33.500 Rust + 3.600 JS de UI | `wc -l` sobre el clon (medido) |
| LOC NPM | ~28.500 JS/TS | `wc -l` sobre el clon (medido) |
| RAM de NPM | ~246 MB en reposo (v2.17) | guía de terceros, no medición propia |
| RAM objetivo rewirust | ≤40 MB reposo, ≤80 MB con store | presupuesto de diseño, a validar en F0 |
| Arquitecturas RouterOS | arm, arm64, x86 | documentación oficial |
| arm32v5 en hEX Refresh | sí, solo esa | documentación oficial |

Todo lo marcado como "objetivo" o "estimación" es una hipótesis de trabajo, no un resultado
medido. Los spikes de F0 existen precisamente para convertir esas hipótesis en datos.
