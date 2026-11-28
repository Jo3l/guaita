# guaita — Proxy inverso gestionado, con inspección por host y anti-abuso

**Informe técnico v2** · 2026-11-25 · sustituye la recomendación de la v1 (ver
`docs/adr/0002-nginx-en-el-camino.md`)

---

## 1. Resumen ejecutivo

**Cambio de recomendación respecto a la v1.** La v1 proponía un proxy Rust propio (fork de
wirust) con nginx opcional delante. Con los requisitos nuevos —*configuración específica de
nginx por host* y *panel Nuxt reutilizando la UI de TransMule*— esa propuesta deja de encajar
por dos motivos:

1. **Si el panel permite escribir directivas de nginx, nginx tiene que estar en el camino.**
   Emular un subconjunto de nginx y llamarlo "configuración específica de nginx" es una
   promesa que se rompe en el tercer snippet que alguien copie de Internet.
2. **El panel sale de TransMule, no de cero.** TransMule es GPL-3.0 (`LICENSE`, 631 líneas) y
   asumir esa licencia para guaita permite **portar** sus 17 componentes `S*` en vez de
   reescribirlos. wirust, también `GPL-3.0-only`, deja de estar vetado por licencia; se descarta
   igualmente por diseño (§3).

**Recomendación v2: nginx en el camino + núcleo propio en Rust + panel Nuxt portando la UI de
TransMule, todo el producto bajo GPL-3.0-only.** En concreto:

```
cliente ──TLS/H3──▶ nginx :443 ──unix socket──▶ core (Rust) ──▶ app
                    (config real, certs,          (inspección, reglas,
                     estáticos, límites)           bans, routing fino)
```

- **nginx** hace lo que lleva veinte años haciendo bien: TLS, HTTP/3, estáticos, caché,
  `limit_req`, y **la configuración avanzada por host es nginx de verdad**, validada con
  `nginx -t`.
- **core** es un proxy HTTP pequeño (unos 3.000 LOC al principio) que se coloca como upstream
  de nginx por socket Unix: ve el HTTP completo, guarda flujos por host, aplica reglas y
  bloquea.
- **panel Nuxt 3 en modo SPA** (sin SSR): build estático servido por nginx, API en el core.
- **Sin Node, Python, certbot ni s6 en ejecución.** Dos procesos, ~40–60 MB RSS.

**Qué se gana frente a la v1:** paridad real con NPM en configuración, certificados y
estáticos; HTTP/3 y caché gratis; y el core se reduce a lo que nadie más hace (inspección +
reglas + ban), que es la parte diferencial.

**Qué se pierde:** el fingerprint TLS del cliente (JA3/JA4) ya no está disponible, porque nginx
no lo expone en OSS; y hay un salto extra por petición (~0,1–0,3 ms) en los hosts con
inspección activa.

**Decidido:** licencia **GPL-3.0-only** para todo el producto (ADR 0005). El panel **porta** los
componentes y temas de TransMule en lugar de reescribirlos. nginx sigue siendo el **único**
componente de terceros en ejecución. Nombre: **Guaita**. Stack: **Rust en el core, TypeScript
en el panel** (Nuxt 3 compila a estáticos; no hay Node en ejecución). El razonamiento, con
números, está en §2.1.

**Esfuerzo:** MVP 13–15 semanas —una menos que el escenario MIT, que incluía reescribir los 17
componentes `S*`—; producto completo ~6 meses. Lo que **no** se toma sigue siendo el fork de
wirust: su motor no encaja por diseño, no por licencia (§3, §16).

**Nombres:** `Talaia` queda descartado — es una empresa de analítica de tráfico de red
adquirida por Auvik, exactamente nuestro sector. Candidatos verificados en §17.

---

## 2. Requisitos y cómo se cumplen

| Lo que pediste | Cómo se cumple | Riesgo |
|---|---|---|
| Crear hosts de proxy como NPM | Modelo de datos y plantillas de NPM (MIT) + formulario en el panel; el core genera el `server{}` de nginx y lo recarga | ninguno |
| Configurar proxy por host (upstream, esquema, WS, HSTS, forzar SSL) | Campos del formulario → plantilla `proxy_host.conf` | ninguno |
| Configurar certificado SSL como NPM | ACME HTTP-01/DNS-01 propio (sin certbot) + importados + autofirmados; renovación y aviso | DNS-01 requiere credenciales del proveedor |
| **Configuración específica de nginx** | **Es nginx real**: textarea de snippet insertado en el `server{}`, validado con `nginx -t` y con el error exacto devuelto al panel | snippets que rompan el `if`/`location` se rechazan; hay que educar al usuario |
| Ver en tiempo real las llamadas, **separadas por host** | El core etiqueta cada flujo con el `vhost_id` que le pasa nginx; SSE + lista filtrable por host | coste de memoria; límites por host |
| Reglas sobre las llamadas con acciones (redirección, bloqueo, errores) | Motor propio: reglas por atributos + contadores tipo fail2ban, con acciones inmediatas y con TTL | falsos positivos → simulador y dry-run |
| Licencia GPL-3.0-only | Todo el producto bajo GPLv3; el panel porta el código GPL-3.0 de TransMule | nada **AGPL** (nginx-ui, pangolin) puede entrar (§16) |
| Panel Vue 3 + Nuxt últimas versiones | Nuxt 3 SPA (`ssr: false`, como TransMule), componentes `S*` **portados** y temas tron/sark | ninguno: es el mismo código de UI (§15) |
| Correr en cualquier entorno, p. ej. RouterOS | Contenedor único: nginx + core + UI estática; armv7/arm64/x86 | armv5 del hEX Refresh es el punto débil (§6) |
| Lenguaje del backend | **Rust** en el core; TypeScript solo en el panel (§2.1) | nadie mantiene Rust hoy: se asume la curva |

---

## 2.1 Stack y decisión de lenguaje

**Core en Rust. Panel en TypeScript. Node no se ejecuta en producción.**

| Criterio | Rust | Node/TS | Go (alternativa) |
|---|---|---|---|
| RSS en reposo (proxy + captura) | **12–25 MB** | 60–120 MB | 20–35 MB |
| Arranque hasta servir | **< 50 ms** | 300–800 ms + calentamiento JIT | < 50 ms |
| Imagen | **15–20 MB** (scratch/alpine) | ~130 MB de runtime + 50–100 MB de `node_modules` | 20–30 MB |
| Multi-arch | estático musl, armv7/arm64 | armv7 pesado, armv5 imposible | estático |
| Pausas de GC | ninguna | sí | sí |
| Superficie de ataque | sin runtime ni dependencias dinámicas | runtime + árbol de dependencias | binario |

El router tiene **256 MB–1 GB para todo**: RouterOS, nginx, el core y el store de flujos. Con
Node, el runtime se come el presupuesto antes de procesar una petición. Docker no cambia nada
de eso: el contenedor comparte la RAM del router, solo resuelve el empaquetado.

TypeScript se queda donde aporta y donde vas a trabajar más: **el panel**. Nuxt compila a
estáticos y en ejecución no hay Node.

Si algún día el core lo tiene que mantener alguien que no escribe Rust, la alternativa es
**Go** (+10–15 MB, mismo modelo de binario estático). Node no es una alternativa *para el core
en este hardware*, y no por preferencia: no cabe.

Stack del core: `tokio`, `hyper`/`axum`, `rustls` (solo hacia el upstream), `rusqlite`,
`serde`, `liquid`, `arc-swap`, `instant-acme`, `tracing`, `prometheus`.

## 3. wirust: qué es y qué se puede tomar

`github.com/dec0iiyy/wirust`, v0.6.0, **GPL-3.0-only**, ~33.500 LOC Rust + 3.600 LOC de UI
vanilla. Es un proxy **directo** de depuración: `CONNECT`, MITM con CA local, fingerprint
JA4/JA3, captura de flujos con presupuesto de memoria, reglas TOML, breakpoints, scripts Rhai,
HAR, replay, WebSocket, gRPC, UI embebida.

**Veredicto de reutilización (código):** legalmente posible —`GPL-3.0-only` es compatible con
guaita—, pero **no se usa**: su motor está construido alrededor de `CONNECT` y no encaja.
**Veredicto de reutilización (diseño):** alto, y hay que aprovecharlo conscientemente:

| Idea de wirust | Cómo la usamos |
|---|---|
| `Tee` acotado que copia cuerpos sin romper el streaming | mismo patrón en el core (copiar hasta N bytes, seguir reenviando) |
| Presupuesto de memoria con anillo y expulsión de flujos terminados | mismo modelo: `max_flows` + `max_memory` |
| Esquema `Flow` versionado y SSE para el tiempo real | mismo contrato JSON, para que las ideas de UI sean portables |
| Reglas con match + acción única y recarga por cambio de fichero | mismo modelo de datos, pero en YAML y con contadores |
| Plano de control con token, `Host`/`Origin` validados y CSP estricta | se hereda el diseño de seguridad, no el código |

Con licencia GPL-3.0 en guaita, copiar de wirust **sí** es compatible, pero su motor está
construido alrededor del túnel `CONNECT` (un upstream por túnel, CA al vuelo, sin tabla de
vhosts): sirve como donante de ideas y de piezas sueltas, no como base del core.

---

## 4. Nginx Proxy Manager: qué se reutiliza de verdad

`NginxProxyManager/nginx-proxy-manager` (rama `develop`), **MIT**, ~28.500 LOC.

| Pieza | Licencia | ¿Se reutiliza? |
|---|---|---|
| `backend/templates/*.conf` (Liquid) | MIT | **No se copian**: se escriben las nuestras (5 plantillas de ~40 líneas). NPM queda como referencia de qué directivas importan y en qué orden |
| Modelo de datos (proxy/redirect/dead/stream/cert/access_list/user/audit) | MIT | **Sí**, como punto de partida del esquema |
| Patrón `nginx -t` → escribir → `nginx -t` → reload, con rollback y estado `offline` | MIT | **Sí**, es el patrón correcto |
| Stack (Node + Debian + s6 + certbot, ~250 MB RSS) | MIT | **No**: contradice "cualquier entorno" |
| UI React | MIT | No: el panel va en Nuxt por coherencia con TransMule |

Escribir las plantillas propias cuesta 3–4 días más que adaptar las suyas, y a cambio no se
hereda su modelo de campos ni sus decisiones. MIT es compatible con GPLv3, así que si algún día
conviene copiar una plantilla suya, basta con mantener la atribución en `NOTICE`.

---

## 5. Por qué nginx va en el camino

### 5.1 Lo que aporta

- TLS maduro: sesiones, OCSP stapling, ciphers, HTTP/3 (QUIC), `ssl_preread`.
- Estáticos y caché: `sendfile`, `open_file_cache`, `proxy_cache`.
- Borde ya resuelto: `limit_req`, `limit_conn`, `auth_basic`, `map`, `geo`, `real_ip`,
  gzip/brotli, `sub_filter`.
- **La configuración que el usuario escribe es real**, con su documentación y sus ejemplos.
- Un ACME oficial (`ngx_http_acme_module`, HTTP-01) que no usaremos — mejor el nuestro, que
  también hace DNS-01 — pero que demuestra que el ecosistema va en esta dirección.

### 5.2 Lo que cuesta

| Coste | Magnitud | Mitigación |
|---|---|---|
| Un salto más por petición | ~0,1–0,3 ms loopback/socket Unix | toggle "inspeccionar" por host: apagado = nginx va directo al app |
| Dos procesos | +12–20 MB RSS | el core es el PID 1 y supervisa a nginx |
| Doble fuente de verdad (vhost en nginx y en el core) | confusión si se editan a mano | el core **es** el único que escribe `/data/nginx/`; edición manual deshabilitada por defecto |
| Recarga de nginx para aplicar cambios y bans | 10–50 ms, no corta conexiones | lote de bans cada 5–10 s, máximo 1 recarga por ventana |
| Sin JA3/JA4 del cliente | pérdida real | documentarlo; el fingerprint TLS es una función de proxy directo, no de borde |

### 5.3 La alternativa que descartamos (y por qué)

Core propio terminando TLS (sin nginx) habría que añadir: SNI, ACME servidor, estáticos,
caché, límites, HTTP/3, y **un subconjunto de directivas nginx**. Son 6–8 semanas más y el
resultado siempre será *casi* nginx, que es la peor posición posible: el usuario copia un
snippet, no funciona, y la culpa es nuestra.

---

## 6. RouterOS con dos procesos

### 6.1 Lo que sigue siendo cierto

- Contenedores solo en **arm, arm64, x86**; `device-mode` con confirmación física; sin compose;
  sin netfilter usable; datos en disco externo; `memory-high`/`memory-max`; modo "Layer2"
  equivalente a `--network host`.
- El propio ejemplo oficial de MikroTik ejecuta nginx en un contenedor.
- hEX Refresh (EN7562CT) solo acepta **arm32v5**.

### 6.2 Presupuesto real

| Componente | RSS en reposo | Notas |
|---|---|---|
| nginx (Alpine, 1 worker) | 10–20 MB | sube con `proxy_cache` y conexiones |
| core (Rust) | 15–25 MB | + store de flujos (8 MiB por defecto en router) |
| UI estática | 0 | la sirve nginx desde disco |
| **Total** | **30–50 MB** | viable en 256 MB; cómodo en RB5009 (1 GB) |

### 6.3 El punto débil: armv5

Alpine no publica imágenes `arm/v5`. Para el hEX Refresh hay que compilar nginx y el core para
`armv5te` con musl (`-Zbuild-std` en Rust). Es un spike, no una promesa. Decisión por defecto:
**soporte oficial armv7/arm64/x86; armv5 "experimental, sin garantía"**.

---

## 7. Arquitectura

```
                    ┌────────────────────────── contenedor / host ──────────────────────────┐
   :80  ───────────▶│ nginx                                                                 │
   :443 ─TLS/H3────▶│  ├─ /.well-known/acme-challenge/  → /data/acme (reto ACME)            │
                    │  ├─ /admin/                       → UI estática (Nuxt SPA)             │
                    │  ├─ assets/estáticos              → disco (sin inspección)             │
                    │  └─ location /  ──unix socket──▶ core ──▶ upstream del vhost          │
                    │                                   │                                   │
                    │                                   ├─ FlowStore (ring, por host)        │
                    │                                   ├─ reglas + acciones                 │
                    │                                   ├─ ban engine ──▶ nginx (geo map)     │
                    │                                   │              └─▶ RouterOS (REST)    │
                    │                                   ├─ SQLite (/data/guaita.db)        │
                    │                                   └─ API + SSE (/admin/api)            │
                    │ nginx config: /data/nginx/*.conf  (generada y validada por el core)   │
                    └───────────────────────────────────────────────────────────────────────┘
```

### 7.1 Los dos modos por host

| Modo | Camino | Qué se gana | Qué se pierde |
|---|---|---|---|
| `inspect: on` (por defecto) | nginx → core → app | captura, reglas con cuerpo, ban con contexto | ~0,2 ms y memoria del store |
| `inspect: off` | nginx → app | rendimiento máximo, cero memoria de flujos | sin vista de tráfico ni reglas de cuerpo; los bans siguen aplicándose en nginx |

El modo apagado no es un adorno: es lo que permite poner un CDN de estáticos o un vídeo en el
mismo proxy sin pagar el precio de la inspección.

### 7.1.1 Varios destinos por host

Un host puede tener hasta 16 destinos (`upstreams: [{url, weight, backup}]`) con estrategia
`round_robin` (reparto suave por pesos), `least_conn` o `ip_hash`; `upstream` sigue siendo el
atajo de un destino. **Con inspección apagada** reparte nginx: se renderiza
`upstream guaita_<id> { … }` y `proxy_pass http://guaita_<id>`. **Con inspección encendida** el
cliente es el core, así que reparte él (`balance.rs`): pesos, peticiones en vuelo, destinos
`backup`, aparta 10 s el destino que falla y reintenta en otro las peticiones sin cuerpo, que es
lo que hace `proxy_next_upstream` en nginx. Los health checks activos quedan fuera: son de
NGINX Plus y aquí se usa el criterio pasivo.

### 7.1.2 Certificados

El almacén es `/data/certs/<id>/{fullchain,privkey}.pem` (0600). Un host nace con autofirmado
(`rcgen`, CN = hostname, SAN = hostname + alias); `PUT /api/hosts/:id/certificate` acepta un par
PEM propio y `POST /api/hosts/:id/acme` pide uno a una CA ACME. El reto HTTP-01 se resuelve en
nginx desde `/data/acme/.well-known/acme-challenge/` —una `location` en cada `server{}`— de modo
que la validación no depende de la aplicación de detrás ni de que la inspección esté encendida.
La cuenta ACME vive en `/data/acme/account.json` y se renueva sola cada 6 h cuando faltan menos de
30 días para caducar.

### 7.2 Una petición, paso a paso

1. nginx termina TLS, elige `server{}` por SNI/Host y aplica `limit_req`, cabeceras, etc.
2. Si el host tiene inspección, `location /` hace `proxy_pass` al socket Unix con
   `X-RW-Host-Id` y `X-Forwarded-For/Proto`.
3. El core resuelve el vhost por ese id (no confía en el `Host` para enrutar, solo para
   mostrar), comprueba blocklist y listas de acceso.
4. Construye el flujo (`flow_id`, tiempos, cabeceras) y lo publica por SSE.
5. Aplica reglas de petición: pueden responder (`403`, `301`, `503` con cuerpo propio),
   reescribir cabeceras, mapear a otro upstream o retardar.
6. Reenvía al upstream del vhost (HTTP/1.1, o h2 para gRPC) con `Tee` acotado.
7. Al terminar la respuesta, publica el flujo completo y actualiza contadores de ban.
8. Si el motor decide bloquear, escribe la IP en `/data/nginx/bans.map` y recarga nginx en
   lote; opcionalmente empuja a RouterOS.

### 7.3 Detalles que evitan sorpresas

- **Socket Unix** (`/data/run/core.sock`) en vez de TCP: no hay puerto expuesto y el core sabe
  que la única fuente posible es nginx.
- **IP real**: el core toma el cliente de `X-Forwarded-For` (última IP no confiable) y solo
  acepta esa cabecera del socket.
- **Streaming**: nginx respeta `X-Accel-Buffering: no` del upstream; el core lo propaga si el
  app lo envía, y hay toggle por host para SSE.
- **gRPC**: nginx usa `grpc_pass unix:/data/run/core.sock` en los hosts gRPC; el core habla
  h2c en esa ruta y h2 hacia el app.
- **WebSocket**: `proxy_http_version 1.1` + `Upgrade`/`Connection` generados por plantilla.
- **Cuerpos grandes**: `client_max_body_size` y `proxy_request_buffering` por host, expuestos
  en el formulario.

---

## 8. Configuración de nginx: generación y editor

### 8.1 Generación

```
modelo (SQLite) ──▶ plantilla ──▶ /data/nginx/hosts/<id>.conf
                              └─▶ nginx -t
                                    ├─ ok    → mv atómico + reload (debounce 2 s)
                                    └─ error → no se escribe, se guarda el stderr y el host
                                               queda "offline" con el error, sirviendo la
                                               última configuración válida
```

- Cinco plantillas propias: `proxy_host`, `redirect_host`, `dead_host`, `stream` (v1.5) y los
  parciales `_listen`, `_certificates`, `_tls`, `_hsts`, `_access`, `_bans`.
- El `server{}` generado apunta al core por socket Unix y le pasa `X-RW-Host-Id`.
- Se conserva la última configuración válida por host; un cambio que rompe se revierte solo.

### 8.2 El snippet avanzado: moderno, no un textarea

El usuario que quiera directivas propias escribe **nginx de verdad**, pero con herramientas:

| Pieza | Implementación |
|---|---|
| Editor | **CodeMirror 6** con el modo nginx de `@codemirror/legacy-modes` (MIT, 6.5.5, verificado) — ligero, sin Monaco |
| Validación en vivo | debounce 500 ms → se renderiza el `server{}` completo y se ejecuta `nginx -t` contra un fichero temporal; el resultado vuelve con la **línea del snippet**, no del fichero generado |
| Diagnóstico | traducción de los errores de nginx: `unknown directive` → "no existe en este build" (con la lista de módulos de `nginx -V`); `invalid number of arguments` → firma esperada; `duplicate` → conflicto con lo que genera el formulario |
| Versión visible | badge permanente con `nginx -v` y los módulos compilados, al lado del editor y en cada vhost. El usuario sabe contra qué versión escribe |
| Vista del resultado | pestaña "config final" con el `server{}` completo y el snippet resaltado en su sitio |
| Historial | cada guardado versiona el snippet; diff entre versiones y rollback de un clic |
| Biblioteca | snippets curados (SPA fallback, caché, rate-limit, CORS, basic auth, redirecciones, WebSocket) con la versión en la que se probaron |

**Aislamiento del snippet.** Un snippet con llaves desbalanceadas podría cerrar el `server{}`
e inyectar configuración global que afecte a otros vhosts. Antes de validar: se comprueba el
balance de llaves, se rechazan directivas de primer nivel `server`/`http`/`stream`/`events`, y
se verifica que el número de bloques `server{}` de la config completa coincide con el número de
hosts. Si no cuadra, no se aplica.

### 8.3 Actualizaciones sin sorpresas

Cuando cambia la imagen (nueva versión de nginx):

1. Se ejecuta el binario nuevo contra **todos** los `server{}` generados, en un directorio
   temporal.
2. Si todos pasan, se cambia. Si alguno falla, la actualización se detiene y el panel lista
   los vhosts afectados con el error y la versión de origen.
3. El usuario decide: corregir el snippet, desactivar el host o quedarse en la versión
   anterior.

Esto convierte "avísame de la versión" en "no te rompo nada al actualizar", que es lo que de
verdad se necesita.

### 8.4 Detalles que muerden

| Detalle | Regla |
|---|---|
| `geo` solo existe en contexto `http` | el mapa de bans se incluye en `http` y los `server{}` lo consultan con `if ($blocked) { return 403; }` |
| `include` con rutas relativas | todas las rutas se generan **absolutas**; el prefijo de nginx y el del core no tienen por qué coincidir |
| `if` es peligroso | solo con `return` o `rewrite ... last`; nunca con `proxy_pass` |
| Rotar certificado | certificado y config se sustituyen **en la misma transacción**: borrar el cert antes del reload es una caída |
| Recarga | debounce 2 s para cambios de host, lote de 5–10 s para bans, tope de recargas por minuto |
| Test de config | siempre `nginx -t -c /data/nginx/nginx.conf` (config completa), nunca el fichero suelto |
| Conteo de bloques | tras renderizar, el número de `server{}` debe igualar el número de hosts activos |

### 8.5 Lo que no se hará

- **Un parser propio de nginx para validar semántica.** `nginx -t` es la verdad; cualquier
  parser que escribamos mentirá antes que nginx.
- **Un editor visual completo de nginx.** Se cubren las directivas del formulario y el resto va
  al snippet; intentar representar todo nginx en formularios es un producto distinto y peor.

## 9. Certificados

- ACME propio en el core (`instant-acme`), **sin certbot**:
  - **HTTP-01**: escribe el token en `/data/acme/`, nginx lo sirve en un `location` global
    anterior a los vhosts. Requiere :80 accesible.
  - **DNS-01**: Cloudflare y deSEC en v1; resto por interfaz `DnsProvider`. Necesario para
    wildcards y para CGNAT/IP dinámica.
  - **TLS-ALPN-01**: descartado (nginx necesitaría el certificado antes de tenerlo).
- Renovación a 30 días, 3 intentos/día durante 3 días, aviso persistente en el panel y webhook.
- El certificado nuevo se valida (cadena + clave + SAN) antes de entrar en la config; el
  anterior sigue sirviendo hasta el reload exitoso.
- Claves en `/data/certs/<id>/` con 0600; nunca en la base de datos; exportables solo con
  confirmación explícita.
- Importados y autofirmados: mismo flujo, sin ACME.

---

## 10. Inspección por host

- Cada flujo lleva `vhost_id`, `host`, `scheme`, `client_ip`, método, ruta, status, tiempos,
  bytes, y cuerpos hasta `--body-limit` (1 MiB por defecto, configurable por host).
- Decodificación de `gzip`, `deflate`, `br`, `zstd` sobre la copia, nunca sobre el flujo real.
- Vista en tiempo real por SSE, con selector de host y "todos"; filtros por texto y por campos
  (`host:`, `status:5xx`, `method:POST`, `ip:`, `path:`).
- Retención: anillo en memoria con dos topes (`max_flows`, `max_memory`). En RouterOS, 8 MiB
  por defecto; en servidor, 128 MiB. Opcional: volcado a HAR rotado en `/data/flows` para
  conservar sesiones.
- Privacidad: redacción configurable de cabeceras (`authorization`, `cookie`, `set-cookie`) y
  de patrones en cuerpos; por defecto **sí** se redactan en la UI y en la exportación.

---

## 11. Reglas y acciones

Dos familias en el mismo fichero y la misma UI, porque en la práctica son la misma cosa:

### 11.1 Reglas por atributos (inmediatas)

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

### 11.2 Reglas por comportamiento (tipo fail2ban)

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
    ttl: [1h, 6h, 24h, 7d]     # escalado por reincidencia
    max_per_day: 3
  dry_run: true                 # primera semana
```

### 11.3 Acciones disponibles

| Acción | Efecto | Dónde se aplica |
|---|---|---|
| `block` | cierra o devuelve 403 | core (y nginx si es un ban) |
| `status` | status + cuerpo arbitrarios | core |
| `redirect` | 301/302/307/308 con plantilla de URL | core |
| `rewrite_headers` | set/add/remove/replace, request o response | core |
| `rewrite_body` | regex o JSON path, con límite de tamaño | core |
| `map_remote` / `map_local` | cambia upstream o sirve fichero | core |
| `delay` / `throttle` | latencia o ancho de banda | core |
| `ban` | blocklist con TTL y escalado | core + nginx + RouterOS |
| `notify` | webhook, ntfy, email | core |

### 11.4 Seguridad del motor

- **Simulador**: "probar esta regla contra los últimos N flujos" antes de activarla. Es la
  herramienta que evita el desastre.
- `dry_run` por regla y global; toda decisión guarda evidencia (regla, puntuación, 5
  peticiones de muestra).
- Allowlist que siempre gana: loopback, rangos privados configurables, IPs de administración,
  y la IP del propio nginx.
- Un ban manual cancela el automático para esa IP hasta que expire o se borre.
- Límite duro de IPs en seguimiento (LRU, 100k por defecto ≈ 12 MB).

### 11.5 Reglas de serie

El motor arranca con seis reglas de ejemplo cargadas (`/data/rules.json`), que son a la vez la
respuesta a «¿qué se puede hacer con esto?» y el sustituto del checkbox *block common exploits*
de Nginx Proxy Manager:

| Regla | Cuándo | Acción |
|---|---|---|
| `exploits-paths` | `.git`, `.env`, `.htaccess`, backups, phpMyAdmin | `404` |
| `exploits-sqli` | `union select`, `concat(` en la query | `403` |
| `exploits-injection` | XSS en query, `GLOBALS`, `proc/self/environ`, `base64_decode(` | `403` |
| `exploits-traversal` | `../` en la ruta y SSRF en parámetros | `403` |
| `login-bruteforce` | 3 fallos 401/403/429 en 30 min por IP | ban 1 h → 6 h → 24 h → 7 d |
| `scanner-agents` | User-Agent de nikto, nuclei, sqlmap, gobuster, nmap… | ban 24 h, **en simulación** |

Las de serie se pueden editar y desactivar, pero no borrar: son documentación viva del motor.
`scanner-agents` viene en `dry_run` a propósito — primero cuenta y muestra qué habría bloqueado,
y solo después se activa. El panel tiene un simulador que prueba cualquier regla contra los
flujos recientes sin tocar contadores ni bans.

---

## 12. Aplicación de bloqueos

| Capa | Mecanismo | Disponible en |
|---|---|---|
| core | consulta de blocklist O(1), `403`/`444` | siempre |
| nginx | `geo $rw_blocked { include /data/nginx/bans.map; }` + `if ($rw_blocked) { return 403; }`, recarga en lote | siempre (es nuestro nginx) |
| RouterOS | `PUT /rest/ip/firewall/address-list` con `timeout`, regla `drop` en `input` | contenedor RouterOS |
| nftables | set `guaita_block` con `timeout` | host con `CAP_NET_ADMIN` |
| CrowdSec | push a LAPI / consumo de listas | interoperabilidad opcional |

El bloqueo en nginx corta antes de llegar al core (más barato) y sobrevive a un reinicio del
core. El de RouterOS corta en el firewall del router, a velocidad de línea. Los tres se pueden
usar a la vez.

Implementado en v1: core y nginx. El core responde `403` al instante; un bucle cada 5 s vuelca
los bans activos a `/data/nginx/bans.map`, valida con `nginx -t` y recarga (tope de 8
recargas por minuto, sin recarga si el mapa no cambió). El bloqueo del borde no se aplica al
`server{}` del panel: un ban no puede dejar sin administración al operador. RouterOS y
nftables quedan para F6.

---

## 13. Modelo de datos

Igual que la v1 (SQLite, WAL), con tres cambios: `proxy_host.inspect`, `proxy_host.advanced`
(snippet nginx) y `proxy_host.upstream_headers` (JSON). Tablas: `proxy_host`,
`redirect_host`, `dead_host`, `stream`, `certificate`, `access_list`, `user`, `audit_log`,
`ban_event`, `blocklist`, `rule`, `setting`.

Los cuerpos **no** van a la base de datos. Los flujos viven en memoria; opcionalmente se
vuelcan a HAR en `/data/flows`.

---

## 14. API

```
GET    /api/health                       estado, versión, uptime, puertos de vhosts
GET    /api/auth/status                 setup pendiente, sesión, correo, TOTP
POST   /api/auth/setup                  primer acceso: correo + contraseña
POST   /api/auth/login                  correo + contraseña + TOTP si está activo
POST   /api/auth/logout                 cierra la sesión
POST   /api/auth/recover                enlace de un solo uso por correo
POST   /api/auth/reset                  nueva contraseña con ese enlace
GET|POST|PATCH|DELETE /api/hosts[/:id]  + /enable /disable /validate
GET    /api/hosts/:id/history           versiones del host (metadatos)
GET    /api/hosts/:id/history/:v        host completo en esa versión
POST   /api/hosts/:id/rollback/:v       restaura y aplica esa versión
GET    /api/hosts/:id/certificate       CN, emisor, SAN y caducidad del certificado
PUT    /api/hosts/:id/certificate       sube el par PEM (cert + clave)
POST   /api/nginx/preflight             nginx -t por vhost, sin tocar la config
GET    /api/hosts/:id/config            config nginx generada (solo lectura)
GET    /api/certificates  POST /api/certificates  POST /api/certificates/:id/renew
GET    /api/flows?host=&status=&q=&limit=&after=
GET    /api/flows/:id
GET    /api/events                      SSE
GET|POST|PATCH|DELETE /api/rules[/:id]  POST /api/rules/:id/simulate
GET|POST|DELETE /api/bans[/:ip]
GET    /api/logs?host=&type=access|error&lines=
GET    /api/settings PATCH /api/settings
GET    /api/backup    POST /api/restore
GET    /metrics  /healthz  /readyz
```

---

## 15. Panel: Nuxt 3 + componentes de TransMule

### 15.1 Lo que hay en TransMule (medido)

- Nuxt **3.21.1**, Vue **3.5.29**, SPA (`ssr: false`), Sass, i18n opcional.
- 17 componentes `S*` (~954 LOC): `SButton`, `SInput`, `SInputNumber`, `SSelect`, `SSwitch`,
  `SCheckbox`, `SFormItem`, `SDialog`, `STable`, `STabs`/`STabPane`, `STag`, `SAlert`,
  `SLoading`, `SProgress`, `SContextMenu`, `SDivider`, `SPagination`.
- Temas por variables CSS `--s-*` con `[data-theme="..."]`: 9 temas (tron, sark, light,
  matrix, xp, spectrum, lumon, steam, starcraft).
- Los componentes **no tienen dependencias de la app**: solo Vue. Son portables tal cual.

### 15.2 Licencia: se porta, no se reescribe

`TransMule/LICENSE` es **GPL-3.0** y el producto entero de guaita también (ADR 0005), así que
`components/s/*.vue`, `_themes.scss` y `useTheme.ts` se **copian tal cual** al panel: no hay
obra derivada que evitar, es la misma licencia del mismo licenciante.

| Pieza | LOC | Trabajo |
|---|---|---|
| 17 componentes `S*` | ~950 | 0: se copian; solo se ajustan las rutas de import |
| Temas tron + sark | ~120 variables CSS | 0: `_themes.scss` se copia y se dejan los dos temas de la v1 |
| Layout, tablas, modales | patrón conocido | se diseña con los mismos componentes |

Se mantiene la misma API (`<SButton variant="primary" :loading>`), con lo que el panel y
TransMule comparten no solo el aspecto sino el código: un arreglo en un `S*` vale para los dos.

### 15.3 Cómo se sirve

- `nuxt generate` → estáticos en `/data/ui/`, servidos por nginx en `/admin/`.
- Sin Node en ejecución: requisito para RouterOS y para no arrastrar 200 MB.
- API en el mismo origen (`/admin/api/...` → core por socket), sin CORS.
- Temas tron y sark en v1; el selector de temas es una preferencia local (localStorage), como
  en TransMule.

---

## 16. Licencia

### El mapa

| Componente | Licencia | Consecuencia |
|---|---|---|
| **guaita (todo el repo)** | **GPL-3.0-only** | lo que entre tiene que ser compatible con GPLv3 |
| TransMule (código) | GPL-3.0 | misma licencia y mismo licenciante: se copia sin fricción |
| wirust (código) | GPL-3.0-only | compatible: se puede copiar, pero su motor no encaja (§3) |
| NPM (plantillas y modelo) | MIT | compatible con GPLv3; atribución en `NOTICE` |
| nginx | BSD-2 | compatible |
| hyper, rustls, tokio, protox, liquid, instant-acme | MIT/Apache-2.0 | compatibles |
| nginx-ui, pangolin | **AGPL-3.0** | **prohibido**: obligaría a AGPL-3.0 todo el producto |
| fail2ban | GPL-2.0-only | **incompatible** con GPLv3: solo ideas |
| RouterOS (API REST) | propietario, pero la API es pública | uso permitido |

### Qué implica elegir GPL-3.0

| | MIT + reescritura (descartado) | **GPL-3.0 + código portado** (elegido) |
|---|---|---|
| UI | reescribir 17 componentes (~1 semana) | copiar de TransMule (0) |
| Divergencia visual con TransMule | hay que vigilarla a mano | ninguna: es el mismo código |
| Motor de inspección | propio | propio (la licencia no cambia el diseño, §3) |
| Licencia del producto | MIT | GPL-3.0-only |
| Tiempo hasta MVP | 14–16 semanas | 13–15 semanas |
| Distribución dentro de software propietario | posible | no |
| Edición comercial futura | posible | posible solo siendo titular del copyright y relicenciando |

**Elegido: GPL-3.0-only.** El producto es una herramienta de infraestructura que se entrega
como imagen y binario, no una librería: la libertad de integrarlo en software propietario no
aporta nada hoy, y a cambio se reutiliza el panel entero. Al ser el titular del copyright, la
relicencia futura sigue siendo posible.

Obligaciones que se asumen desde el primer commit: `LICENSE` en la raíz (hecho), cabecera SPDX
en los ficheros nuevos y, en cada release, la fuente del binario exacto (la imagen publica el
tag de commit).

---

## 17. Nombre: Guaita

**Decidido: `Guaita`.** Del catalán/valenciano *guaita*: "el que vigila, el vigilante". Corto,
se pronuncia igual en español y en inglés (`/ˈɡwaj.ta/`), significa exactamente lo que hace el
producto y no arrastra ni "nginx" ni "-proxy".

Disponibilidad comprobada en crates.io, npm y PyPI (404 = libre): los tres libres. El usuario
de GitHub `guaita` existe, pero el repositorio y la imagen viven en tu cuenta
(`github.com/jo3l/guaita`, `ghcr.io/jo3l/guaita`), así que no hay colisión de producto.

Nombres descartados y por qué, para que no se revisite la discusión:

| Nombre | Motivo del descarte |
|---|---|
| Talaia | Talaia Networks, analítica de tráfico de red, **adquirida por Auvik**: mismo sector |
| Portcullis | rechazado por el usuario |
| Vigía | ocupado en crates.io y PyPI, y "vigia" ya significa otra cosa en náutica inglesa |
| Barbican / Redoubt / Umbral / Mirador | ocupados en los registros principales |
| Farero, Celador, Barbacana, Atalayero | válidos; quedan como alternativas si algún día hay que renombrar |

El directorio del proyecto se ha renombrado a `/home/jo3l/www/guaita`.

## 18. Streams L4: qué son y por qué v1.5

NPM llama "Streams" a reenviar **TCP o UDP puro** por puerto: `puerto 5432 → 10.0.0.9:5432`.
No hay Host, ni ruta, ni cabeceras, ni certificado por dominio (si el protocolo lleva TLS, se
pasa tal cual o se mira el SNI con `ssl_preread`), y por tanto **no hay nada que inspeccionar
ni reglas que aplicar** salvo allowlist por IP.

Con nginx en el camino, añadirlo es barato: un bloque `stream {}` con `proxy_pass`, su
plantilla y su formulario. Por eso **baja de "v2" a "v1.5"**: una semana, después del MVP, sin
tocar el core. No entra en la ruta crítica porque no aporta nada a la inspección.

---

## 19. Empaquetado

| Artefacto | Contenido |
|---|---|
| Imagen `ghcr.io/jo3l/<nombre>:latest` | Alpine + nginx + core + UI estática, multi-arch (amd64, arm64, armv7) |
| `docker save` para RouterOS | mismo contenido, `arm64`/`armv7` |
| systemd | binario core + nginx del sistema (o la imagen con `podman`) |
| `install.rsc` | veth, bridge, NAT, mounts, dst-nat 80/443, usuario API para bans |

RouterOS, secuencia:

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

Dentro del contenedor, el core es el PID 1: arranca nginx, vigila su salud, lo recarga cuando
cambia la config y lo reinicia si muere. No hace falta s6 ni supervisord.

---

## 20. Rendimiento

| Escenario | Objetivo | Cómo se mide |
|---|---|---|
| Host con `inspect: off` | ≥ 95 % de nginx puro | wrk/h2load, mismo host |
| Host con `inspect: on`, sin reglas | ≥ 85 % de nginx puro | ídem |
| Host con captura de cuerpos | ≥ 70 %, RSS ≤ 80 MB | ídem + `ps` |
| Recarga con 200 vhosts | ≤ 100 ms | instrumentación del core |
| Ban → efecto en nginx | ≤ 10 s | prueba con `nikto` |

Son criterios de aceptación, no promesas: se publican con el hardware y la versión en
`docs/bench/`.

---

## 21. Roadmap

| Fase | Contenido | Duración | Salida |
|---|---|---|---|
| **F0 Spikes** | nginx + core mínimo por socket Unix con captura; nginx en RouterOS con dos procesos y RAM medida; build armv7; recarga con 100 vhosts | 2 sem | números reales o cambio de arquitectura |
| **F1 Núcleo** | proxy HTTP/1.1 + h2c + WS + gRPC, vhosts, `Tee`, FlowStore, SSE | 3 sem | 3 hosts sirviendo con captura en vivo |
| **F2 Config nginx** | plantillas propias, validación, reload, rollback, hosts/redirect/dead, editor CodeMirror con validación en vivo, historial/diff, preflight de actualización | 4 sem | crear/editar/borrar hosts sin tocar ficheros y con el snippet validado contra el binario real |
| **F3 Panel** | Nuxt SPA, componentes `S*` portados, temas tron/sark, auth+2FA, logs, auditoría, backup | 3 sem | alta de 3 vhosts con TLS en <10 min |
| **F4 ACME** | HTTP-01 + DNS-01 (Cloudflare, deSEC), renovación, avisos | 2 sem | 3 dominios renovando solos |
| **F5 Reglas** | motor + acciones + simulador + dry-run | 2 sem | reglas probadas contra tráfico real |
| **F6 Anti-abuso** | contadores, escalado, evidencias, nginx geo map, RouterOS, nftables, CrowdSec | 3 sem | nikto/nuclei bloqueados con evidencia |
| **F7 Empaquetado** | imagen multi-arch, tar RouterOS, systemd, `install.rsc`, bench | 2 sem | instalación reproducible en 3 entornos |
| **F8 Extras** | streams L4, HAR, replay, WS/gRPC en el visor | 3 sem | paridad con wirust en el visor |

Total: **~24 semanas** de trabajo efectivo; con margen, 6–7 meses.

---

## 22. Riesgos

| # | Riesgo | Prob. | Impacto | Mitigación |
|---|---|---|---|---|
| R1 | Dos procesos no caben o no arrancan bien en RouterOS | media | alto | spike F0 con RAM medida y reinicio; si falla, modo "core con TLS propio" solo para router |
| R2 | armv5 (hEX Refresh) no compila nginx+core | alta | bajo | declarar armv5 experimental; armv7/arm64/x86 oficiales |
| R3 | El snippet avanzado rompe nginx | media | medio | `nginx -t` antes de aplicar + rollback + última config válida |
| R4 | Recargas frecuentes por bans | media | medio | lote cada 5–10 s, máximo 1 recarga por ventana, y `nftables`/RouterOS cuando existan |
| R5 | Falsos positivos de las reglas | media | alto | simulador contra flujos reales, dry-run, allowlist, evidencia |
| R6 | Se pierde JA3/JA4 | cierta | bajo | documentarlo como límite del modo nginx |
| R7 | El código de UI portado diverge de TransMule al evolucionar | media | bajo | se toca primero en TransMule y se copia; comparar pantallas lado a lado |
| R8 | Doble fuente de verdad (nginx a mano) | media | medio | `/data/nginx` gestionado solo por el core; edición manual bloqueada por defecto |
| R9 | DNS-01 con proveedores sin API estable | media | medio | empezar por Cloudflare y deSEC; interfaz para el resto |
| R10 | Panel expuesto por error | media | alto | puerto propio, allowlist, sin credenciales por defecto, 2FA, auditoría |

---

## 23. Decisiones abiertas

| # | Decisión | Opciones | Recomendación |
|---|---|---|---|
| D1 | Licencia | **GPL-3.0-only**, panel portado de TransMule — *decidido* | cerrado |
| D2 | Nombre | Guaita / Farero / Celador / Barbacana / Atalayero | **Guaita** |
| D3 | Inspección por defecto | on / off en hosts nuevos | on, con aviso de coste; off para estáticos |
| D7 | Editor de snippets | CodeMirror 6 / Monaco / textarea | CodeMirror 6 (ligero y con modo nginx MIT) |
| D4 | armv5 | soportar / experimental / no | experimental, sin garantía |
| D5 | Streams L4 | v1.5 / v2 | v1.5 (1 semana, después del MVP) |
| D6 | Persistencia | SQLite / ficheros | SQLite WAL + export TOML para GitOps |

---

## 24. Anexos

### 24.1 Referencias

- wirust: `https://github.com/dec0iiyy/wirust` (`docs/architecture.md`, `docs/design.md`,
  `docs/rules.md`).
- NPM: `https://github.com/NginxProxyManager/nginx-proxy-manager` (`backend/templates/`,
  `backend/internal/nginx.js`).
- TransMule: `/home/jo3l/www/transmule` (`frontend/components/s/`, `assets/scss/_themes.scss`,
  `LICENSE` GPL-3.0).
- nginx `mirror`: los espejos ignoran la respuesta — motivo por el que la inspección va en el
  core y no en nginx.
- nginx ACME: `ngx_http_acme_module`, solo HTTP-01.
- RouterOS container: arm/arm64/x86, `device-mode`, `memory-high`, modo Layer2.
- RouterOS REST y address-list con `timeout`.

### 24.2 Cifras y su origen

| Dato | Valor | Origen |
|---|---|---|
| wirust | 33.500 LOC Rust, 13,8–17 MB de binario | medido sobre el clon y los assets del release |
| NPM | 28.500 LOC JS/TS, ~250 MB RSS | medido / guía de terceros |
| TransMule UI | 17 componentes, ~954 LOC, 9 temas | medido |
| Nuxt / Vue en TransMule | 3.21.1 / 3.5.29 | `node_modules` |
| TransMule, wirust | GPL-3.0 / GPL-3.0-only | `LICENSE` de cada repo |
| Presupuesto RouterOS | 30–50 MB RSS, 2 procesos | diseño, a validar en F0 |

### 24.3 Proyectos de referencia clonados en `research/`

Se clonan para estudiar **lógica**. La licencia decide qué se puede copiar (guaita es
GPL-3.0-only):

| Proyecto | Licencia | Qué miramos | ¿Se puede copiar código? |
|---|---|---|---|
| `nginx-proxy-manager` | MIT | modelo de dominio, plantillas como referencia, UX de formularios | sí, con atribución en `NOTICE` |
| `wirust` | GPL-3.0-only | captura con `Tee`, presupuesto de memoria, esquema de flujo, reglas, UI | sí (compatible); no se usa, ver §3 |
| `nginx-ui` | **AGPL-3.0** | sandbox de `nginx -t`, parseo de `nginx -V`, índice de directivas, conteo de `server{}`, categorización de errores | **no** (AGPL) |
| `crowdsec` | MIT | modelo de decisión: `scenario`, `scope`, `origin`, `duration`, `simulated` | sí |
| `fail2ban` | GPL-2.0 | semántica `findtime`/`maxretry`/`bantime`, y `bantime.increment` (valida nuestro escalado) | no (GPL-2.0-only, incompatible) |
| `cs-routeros-bouncer` | MIT | reconciliación de address-list, lote (`script` vs `api`), timeouts de conexión y comando | sí |
| `lego` | MIT | interfaz de proveedores DNS-01 y comprobación de propagación | sí |
| `acme.sh` | GPL-3.0 | casos raros de proveedores DNS | sí (compatible) |
| `pangolin` | Fossorial (AGPL + comercial) | UI de proxy moderno: organización de pantallas | no (AGPL) |

Lo que se adopta de cada uno está resumido en §3 (wirust), §4 (NPM) y §8 (nginx-ui), y en el
diseño del motor de bans (§11–12: vocabulario de CrowdSec, escalado de fail2ban, reconciliación
del bouncer de RouterOS).
