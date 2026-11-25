# rewirust — Proxy inverso gestionado, con inspección por host y anti-abuso

**Informe técnico v2** · 2026-11-25 · sustituye la recomendación de la v1 (ver
`docs/adr/0002-nginx-en-el-camino.md`)

---

## 1. Resumen ejecutivo

**Cambio de recomendación respecto a la v1.** La v1 proponía un proxy Rust propio (fork de
wirust) con nginx opcional delante. Con los requisitos nuevos —*configuración específica de
nginx por host* y *panel Nuxt reutilizando la UI de TransMule*— esa propuesta deja de encajar
por dos motivos concretos:

1. **Si el panel permite escribir directivas de nginx, nginx tiene que estar en el camino.**
   Emular un subconjunto de nginx y llamarlo "configuración específica de nginx" es una
   promesa que se rompe en el tercer snippet que alguien copie de Internet.
2. **Las dos fuentes de reutilización son GPL-3.0.** wirust es `GPL-3.0-only` y TransMule
   también (`LICENSE`, 631 líneas, GPLv3). Reutilizar código de cualquiera de las dos arrastra
   el producto completo a GPL-3.0.

**Recomendación v2: nginx en el camino + núcleo propio en Rust con licencia MIT + panel Nuxt
con componentes reescritos.** En concreto:

```
cliente ──TLS/H3──▶ nginx :443 ──unix socket──▶ core (Rust, MIT) ──▶ app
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

**Decidido:** licencia **MIT**, todo el producto escrito desde cero. nginx es el **único**
componente de terceros en ejecución; no se copia código ni plantillas de wirust, NPM o
TransMule (NPM se usa como referencia de qué directivas importan, no como fuente).

**Esfuerzo:** MVP 15–17 semanas; producto completo 6 meses. La alternativa GPL (fork de wirust
+ copiar la UI de TransMule) ahorraría ~6 semanas y costaría la licencia (§16).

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
| Licencia MIT | Core y panel escritos desde cero; solo se reutiliza lo MIT/BSD (plantillas de NPM, nginx, crates Apache/MIT) | hay que **no** copiar wirust ni TransMule |
| Panel Vue 3 + Nuxt últimas versiones | Nuxt 3 SPA (`ssr: false`, como TransMule), componentes `S*` **reescritos** y temas tron/sark | 1–2 semanas de reescritura de UI (§15) |
| Correr en cualquier entorno, p. ej. RouterOS | Contenedor único: nginx + core + UI estática; armv7/arm64/x86 | armv5 del hEX Refresh es el punto débil (§6) |

---

## 3. wirust: qué es y qué se puede tomar

`github.com/dec0iiyy/wirust`, v0.6.0, **GPL-3.0-only**, ~33.500 LOC Rust + 3.600 LOC de UI
vanilla. Es un proxy **directo** de depuración: `CONNECT`, MITM con CA local, fingerprint
JA4/JA3, captura de flujos con presupuesto de memoria, reglas TOML, breakpoints, scripts Rhai,
HAR, replay, WebSocket, gRPC, UI embebida.

**Veredicto de reutilización (código):** ninguno, por licencia. **Veredicto de reutilización
(diseño):** alto, y hay que aprovecharlo conscientemente:

| Idea de wirust | Cómo la usamos |
|---|---|
| `Tee` acotado que copia cuerpos sin romper el streaming | mismo patrón en el core (copiar hasta N bytes, seguir reenviando) |
| Presupuesto de memoria con anillo y expulsión de flujos terminados | mismo modelo: `max_flows` + `max_memory` |
| Esquema `Flow` versionado y SSE para el tiempo real | mismo contrato JSON, para que las ideas de UI sean portables |
| Reglas con match + acción única y recarga por cambio de fichero | mismo modelo de datos, pero en YAML y con contadores |
| Plano de control con token, `Host`/`Origin` validados y CSP estricta | se hereda el diseño de seguridad, no el código |

Lo que **no** se puede tomar: el motor, la UI y los textos son GPL. Y aunque la licencia no
fuera un problema, su motor está construido alrededor del túnel `CONNECT` (un upstream por
túnel, CA al vuelo, sin tabla de vhosts), así que servía como donante de ideas, no como base.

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

Escribir las plantillas propias cuesta 3–4 días más que adaptar las suyas, y a cambio el
proyecto es enteramente nuestro: sin atribuciones que arrastrar, sin herencia de decisiones
ajenas y sin riesgo de que un campo del modelo de NPM se cuele en el nuestro.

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
                    │                                   ├─ SQLite (/data/rewirust.db)        │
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

### 8.4 Lo que no se hará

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

---

## 12. Aplicación de bloqueos

| Capa | Mecanismo | Disponible en |
|---|---|---|
| core | consulta de blocklist O(1), `403`/`444` | siempre |
| nginx | `geo $rw_blocked { include /data/nginx/bans.map; }` + `if ($rw_blocked) { return 403; }`, recarga en lote | siempre (es nuestro nginx) |
| RouterOS | `PUT /rest/ip/firewall/address-list` con `timeout`, regla `drop` en `input` | contenedor RouterOS |
| nftables | set `rewirust_block` con `timeout` | host con `CAP_NET_ADMIN` |
| CrowdSec | push a LAPI / consumo de listas | interoperabilidad opcional |

El bloqueo en nginx corta antes de llegar al core (más barato) y sobrevive a un reinicio del
core. El de RouterOS corta en el firewall del router, a velocidad de línea. Los tres se pueden
usar a la vez.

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
POST   /api/setup                       token de un solo uso en el log
POST   /api/auth/login                  2FA opcional
GET|POST|PATCH|DELETE /api/hosts[/:id]  + /enable /disable /validate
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

### 15.2 El problema de licencia

`TransMule/LICENSE` es **GPL-3.0**. Copiar `components/s/*.vue`, `_themes.scss` o `useTheme.ts`
a un proyecto MIT es crear una obra derivada: el panel (como mínimo) tendría que ser GPL-3.0.

**Solución: reescribir, no copiar.** El coste es bajo y está acotado:

| Pieza | LOC | Trabajo |
|---|---|---|
| 17 componentes `S*` | ~950 | 3–5 días reescribiéndolos con la misma API y clases |
| Temas tron + sark | ~120 variables CSS | 1 día: los **valores de color no son código**, se replican; el SCSS se escribe de nuevo |
| Layout, tablas, modales | patrón conocido | se diseña con los componentes nuevos |

Se mantiene la misma API de componentes (`<SButton variant="primary" :loading>`), así que el
conocimiento y los patrones de TransMule se conservan y el código es nuevo y MIT.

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
| wirust (código) | GPL-3.0-only | copiarlo o enlazarlo ⇒ producto GPL-3.0 |
| TransMule UI (código) | GPL-3.0 | copiarla ⇒ panel GPL-3.0 |
| NPM (plantillas y modelo) | MIT | reutilizable con atribución |
| nginx | BSD-2 | reutilizable |
| hyper, rustls, tokio, protox, liquid, instant-acme | MIT/Apache-2.0 | reutilizables |
| RouterOS (API REST) | propietario, pero la API es pública | uso permitido |

### Las dos opciones reales

| | **MIT desde cero** (recomendada) | **GPL con fork** |
|---|---|---|
| Motor de inspección | se escribe (4–5 meses) | se adapta de wirust (4–6 semanas de cirugía) |
| UI | se reescribe (~1 semana) | se copia de TransMule |
| Licencia del producto | MIT | GPL-3.0-only |
| Tiempo hasta MVP | 14–16 semanas | 10–12 semanas |
| Riesgo | motor propio que hay que depurar | divergencia con upstream + herencia de un diseño de proxy directo |
| Edición comercial futura | posible | imposible sin reescribir |

**Recomendación: MIT desde cero.** La diferencia real es de ~6 semanas, no de meses, porque
nginx absorbe TLS, ACME-servidor, estáticos, caché y límites, que era la mitad del trabajo de
un proxy propio. Y el motor resultante está diseñado para ser upstream de nginx y para tener
hosts, que es justo lo que wirust no tiene.

---

## 17. Nombre

`Talaia` queda **descartado**: Talaia Networks era una empresa de analítica de tráfico de red,
adquirida por Auvik. Es exactamente nuestro sector y generaría confusión.

Disponibilidad comprobada hoy en crates.io, npm, PyPI y GitHub (código 404 = libre):

| Nombre | Significado | crates | npm | PyPI | GitHub |
|---|---|---|---|---|---|
| **Guaita** | "el que vigila" (cat./esp.) | libre | libre | libre | usuario ocupado |
| **Farero** | farero, el que cuida el faro y avisa | libre | libre | libre | usuario ocupado |
| **Celador** | vigilante, guardián | libre | libre | libre | usuario ocupado |
| **Barbacana** | barbacana, la defensa delante de la puerta | libre | libre | libre | usuario ocupado |
| **Almena** | almena, el borde que se vigila | libre | libre | libre | usuario ocupado |
| **Atalayero** | el que cuida una atalaya | libre | libre | libre | **libre** |
| Vigía | vigía | ocupado | libre | ocupado | ocupado |

Ninguno tiene el paquete "oficial" en los cuatro registros salvo `Atalayero`, pero el nombre
del repo y de la imagen Docker viven en tu cuenta (`jo3l/<nombre>`), así que lo que importa es
que no haya colisión de producto.

**Mi recomendación: `Guaita`** — corto, se pronuncia igual en español y en inglés, significa
literalmente lo que hace el producto, y no arrastra el prefijo "nginx" ni el sufijo "-proxy".
Segunda opción: `Farero`, por la metáfora del faro que avisa del peligro.

---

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
/container/mounts/add list=MOUNT_RW src=disk1/rewirust dst=/data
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
| **F3 Panel** | Nuxt SPA, componentes `S*` reescritos, temas tron/sark, auth+2FA, logs, auditoría, backup | 4 sem | alta de 3 vhosts con TLS en <10 min |
| **F4 ACME** | HTTP-01 + DNS-01 (Cloudflare, deSEC), renovación, avisos | 2 sem | 3 dominios renovando solos |
| **F5 Reglas** | motor + acciones + simulador + dry-run | 2 sem | reglas probadas contra tráfico real |
| **F6 Anti-abuso** | contadores, escalado, evidencias, nginx geo map, RouterOS, nftables, CrowdSec | 3 sem | nikto/nuclei bloqueados con evidencia |
| **F7 Empaquetado** | imagen multi-arch, tar RouterOS, systemd, `install.rsc`, bench | 2 sem | instalación reproducible en 3 entornos |
| **F8 Extras** | streams L4, HAR, replay, WS/gRPC en el visor | 3 sem | paridad con wirust en el visor |

Total: **~25 semanas** de trabajo efectivo; con margen, 6–7 meses.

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
| R7 | La UI reescrita se desvía del diseño de TransMule | media | bajo | mismos tokens y API de componentes; comparar pantallas lado a lado |
| R8 | Doble fuente de verdad (nginx a mano) | media | medio | `/data/nginx` gestionado solo por el core; edición manual bloqueada por defecto |
| R9 | DNS-01 con proveedores sin API estable | media | medio | empezar por Cloudflare y deSEC; interfaz para el resto |
| R10 | Panel expuesto por error | media | alto | puerto propio, allowlist, sin credenciales por defecto, 2FA, auditoría |

---

## 23. Decisiones abiertas

| # | Decisión | Opciones | Recomendación |
|---|---|---|---|
| D1 | Licencia | **MIT desde cero** — *decidido* | cerrado |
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
