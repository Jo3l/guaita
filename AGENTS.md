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
- **nginx es el único componente de terceros en ejecución.** No añadir Node, Python, certbot ni
  s6 al contenedor.

## Entorno

- **`./dev.sh` es el punto de entrada para desarrollar.** Arranca nginx + core en un contenedor
  y el panel con HMR; no se levantan las piezas a mano (ADR 0006).
- El desarrollo usa `network_mode: host` para ver las interfaces reales; producción sigue siendo
  bridge + veth.
- Los cambios en `core/` se recompilan al guardar; los del panel recargan solos.
- `core/target` es un volumen escrito por root: `cargo` en el host falla con *Permission denied*.
  Los tests y el clippy se lanzan dentro del contenedor:
  `docker exec -e PATH=/usr/local/cargo/bin:/usr/bin:/bin -e CARGO_HOME=/usr/local/cargo -e RUSTUP_HOME=/usr/local/rustup -w /src guaita-dev-guaita-1 cargo test`.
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
- Versión de nginx y módulos visibles en la UI; preflight de todos los vhosts antes de cambiar
  de imagen.

## Core

- Escucha en **socket Unix**; el vhost llega en `X-Host-Id` y se enruta por ese id, nunca por
  `Host`.
- La IP del cliente se toma de `X-Forwarded-For` solo porque el peer es el socket.
- Captura con `Tee` acotado: el cuerpo se reenvía íntegro aunque solo se guarden N bytes.
- Store en memoria con doble tope (`max_flows`, `max_memory`); nada de cuerpos en SQLite.
- Inspección opcional por host (`inspect: on/off`); apagada = nginx va directo al app.

## Panel

- Componentes `S*` **portados tal cual** desde TransMule (mismo código GPL-3.0, misma API
  visual y mismas clases). Temas tron y sark primero.
- Sin SSR: `nuxt generate`. API en el mismo origen, sin CORS.
- Formularios con "añadir" en modal, tablas con acciones, menús contextuales.
- `SButton` renderiza `type="button"` por defecto (`nativeType`): dentro de un `<form>` hay que
  pasar `native-type="submit"` y dejar que dispare `@submit.prevent`; con `@click` además, el
  envío se ejecuta dos veces y **Enter no envía** porque el formulario no tiene botón de envío.
- **vue-tsc**: dentro de un `v-for`, un componente con atributos repartidos en varias líneas (o
  etiquetas muy largas) pierde el ámbito del bucle y `nuxi typecheck` falla con «Cannot find name».
  Si una fila lleva varios controles, extráela a un componente hijo y pásale el elemento como
  prop; el `v-for` queda con una etiqueta corta.

## Bans

- Capas: core (siempre), nginx (`geo` + recarga en lote), RouterOS address-list (REST con
  `timeout`), nftables opcional.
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
