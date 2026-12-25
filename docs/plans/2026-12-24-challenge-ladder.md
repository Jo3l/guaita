# Reto escalonado en lugar del ban por cookie

> Estado: implementado. Sustituye la rebanada 1 de `2026-12-11-ban-scope.md` (el paso `profile` de
> la escalera) y deja el modelo de la escalera igual que lo que hace Cloudflare.

## Por qué

Cloudflare no banea por identidad (cookie propia) ni tiene un id firmado como sujeto del castigo:
el castigo es un **reto** (página JS / managed challenge) con un **pase** de 30 min (`Challenge
Passage`, `cf_clearance`), y la escalada son **reglas escalonadas**: reto → reto → bloqueo de más
duración (su ejemplo de credential stuffing: 4/min → reto, 10/10 min → reto, 20/h → bloqueo 1 día).
Por dirección cruda cuentan solo lo suficiente: su característica de conteo `IP with NAT support`
(`cf.unique_visitor_id`) y `Clearance UUID` existen precisamente para no contar por IP donde hay
NAT.

Nosotros ya tenemos el reto (PoW SHA-256, `ZERO_HEX = 3`, pase HMAC de 30 min) y la escalera por
golpecitos (`Host.ban_steps`). Lo que sobra es el paso `profile` y todo lo que lo sostiene
(`profiles.json`, `profiles.map`, `is_profile_banned`, API `/api/profiles`, sección en Firewall):
un ban que nombra una cookie que el cliente puede tirar, y que en un host rápido ni siquiera
existe porque la cookie solo se entrega con `inspect: on`.

Lo que falta para que la escalera funcione igual en rápido y avanzado:

1. El reto ya pasa por el core en **todo** host `Proxy` no gRPC (`@guaita_challenge`,
   `nginx.rs:1154-1205`), con `inspect: off` incluido. Ahí se puede entregar la cookie del
   visitante (`guaita_vid`, el equivalente a `unique_visitor_id`) sin tocar el modo de inspección.
2. El estado del reto y el pase están atados a la **IP** (`challenge.map`, `guaita_pass` firmado
   sobre la IP): un abusón detrás de un NAT reta a todos sus vecinos y la escalada (`ttl` del
   reto) la sufren todos. En Cloudflare el reto es por petición/visitante; el pase es de quien lo
   resuelve.

## Decisión

- **Fuera el ban por cookie** (`BanStep::Profile`) y toda su maquinaria. La escalera del host se
  queda en `challenge` | `ip`: default `challenge, challenge, ip`; preset "solo reto"
  (`challenge` × 3) = ban por IP opcional, apagado por decisión del operador. `return` y gRPC sin
  reto posible siguen degradando `challenge` a `ip`, como hoy.
- **El reto y el pase son por visitante cuando hay `guaita_vid`**:
  - Se emite `guaita_vid` en el reto (página y 303 del pase) si falta o no verifica, igual que ya
    se emite en un host inspeccionado (`server.rs:3983-3994``, `attach_profile`). Con esto un host
    rápido tiene identidad de visitante en cuanto el visitante pisa el reto.
  - El estado de reto se guarda por visitante: `challenges_vid.map` (clave `<vid> 1;`) con
    `map $guaita_profile_id $guaita_challenged_vid` en `http{}`, al lado del `challenge.map` por
    IP que queda como **fallback para quien no presenta cookie**. Ambos devuelven 418; en el host
    del panel se combinan con `$guaita_local` igual que hoy.
  - `guaita_pass` pasa a firmarse sobre `p1.<vid|->.<ip>.<expires>`: el pase de un visitante no
    vale para otro ni para otra dirección (como `cf_clearance` atado a visitante y dispositivo),
    y sigue valiendo 30 min. `challenge_gate` lo comprueba con el `vid` que llega en la petición
    (o `-` si no hay) y la IP.
  - Colocar un `challenge`: `profile_id` no vacío → marca el visitante; vacío → marca la IP.
- **Contadores y golpes por visitante siempre que haya `vid`** (`counter_key`, `by_profile` →
  `!profile_id.is_empty()`, sin depender de la escalera; el simulador agrupa igual). Un vecino con
  su propio `vid` no sube peldaños por lo que haga otro detrás de la misma IP.
- **La cookie se ata al cliente dentro de la firma**: `v2.<id>.<tag id>.<tag binding>`, ambos
  HMAC-SHA256 con la clave de la instalación; el tag de binding firma el id junto con
  `profile::binding(ip, user-agent)` (que nunca viajan en la cookie). Copiada a otra máquina o
  usada desde otra dirección no verifica (`Check::Copied`), no nombra a nadie, se reemite y se
  registra (`warn!` y un flujo `vid:copied` en hosts inspeccionados).
- **El pase (`guaita_pass`) se firma sobre el visitante y la dirección**, 30 min, para que el pase
  de un navegador no sirva a otro ni viaje a otra IP. La cookie del visitante se emite también en
  `challenge_gate` (página y 303), así un host rápido tiene identidad tras el primer reto.
- **Dificultad del PoW fija en 3 ceros**; la escalada de duración ya la da `rule.action.escalate`
  aplicado al `ttl` del reto (`place_ban` → `challenges.mark`). Cloudflare tampoco sube ceros: sube
  severidad y duración. Sin huella de navegador, sin Turnstile, sin servicio externo.
- Limpieza: se borra lo siguiente y no se escribe ninguna capa de compatibilidad hacia atrás:
  - `core/src/rules.rs`: `ProfileBan`, `Inner.profiles`, `profile_strikes`, `profiles_path`,
    `profile_bans`, `profile_ids`, `is_profile_banned`, `lift_profile`, `remember_profile_ban`,
    `Placed::Profile`, `HostBanPolicy::uses_profile`, lectura/escritura de `profiles.json`.
  - `core/src/hosts.rs`: variante `BanStep::Profile`; al cargar un `hosts.json` con `profile` se
    normaliza a `challenge` (`normalize_ban_steps`), igual que un paso desconocido.
  - `core/src/server.rs`: `/api/profiles` GET/DELETE, corte `is_profile_banned`, rama de
    `record_rule_flow("ban:profile")`, `ban:profile` en la evidencia; `bans_loop` llama a
    `apply_bans(&ips, &challenged_ips, &challenged_vids)`.
  - `core/src/nginx.rs`: `profiles.map`, `profiles_map_path`, `$guaita_profile_blocked` y su
    variante de panel, `if ($guaita_profile_blocked)` por host; `apply_bans` cambia de firma;
    `profile_map_text` fuera.
  - `core/src/notify.rs`: `Event::profile_ban` y su rama.
  - `panel/`: `BanStep` sin `profile`, `utils/ban.ts` (etiquetas y presets `challenge, challenge,
    ip`), `HostBan.vue` (opciones, ayuda, alerta `banProfileNeedsInspect`), `HostActions.vue` si
    pinta el paso, `firewall.vue` sección "Bans por visitante" y columnas, `types/rules.ts`
    (`ProfileBan`, `profiles` en `overview`), `pages/hosts/index.vue` badge `badgeVisitor`, i18n
    es/en de todo lo anterior.
  - `profiles.json` en disco: se **ignora y se borra al arrancar** (los bans por cookie vivos se
    levantan; es el sentido de la limpieza y el operador conserva los bans por IP).
  - Documentación: `docs/deployment.md` (tabla de pasos y nota de límites), `AGENTS.md`
    (secciones Actions/Bans), `site/docs/rules.html` (habla de un `ban_scope` que ya no existe),
    `site/docs/bans.html`, `site/docs/api.html` y `site/docs/hosts.html`.

## Lo que se conserva

- `core/src/profile.rs` (firma HMAC, `Signer`, `COOKIE`, `new_id`, `set_cookie`) y el módulo
  `challenge.rs` con `token`, `page`, `solution_ok`, `pass_cookie`, `pass_ok`; solo cambia el
  payload del pase.
- `guaita_vid` y `map $cookie_guaita_vid $guaita_profile_id`: lo usan los límites por visitante
  (`profile_rps`, `profile_connections`) y ahora el estado de reto. El nombre `profile_id` se queda
  para no romper `hosts.json` ni la config de límites.
- La cookie `guaita_vid` se sigue emitiendo en hosts inspeccionados (como hasta ahora).
- El resto de la escalera, `bans.json`, `ban-history.json`, sinks, feed, notificaciones de `ban`.

## Archivos a tocar

- `core/src/hosts.rs` — `BanStep` sin `Profile`, default y normalización (migración a
  `challenge`), tests.
- `core/src/challenge.rs` — pase con `vid|ip`, `Store::mark_vid`/`vids`/`lift_vid`, `active()`
  con visitante, tests.
- `core/src/rules.rs` — retiro de perfiles, conteo por visitante generalizado, reto por vid/IP,
  retorno `Placed` sin `Profile`, tests.
- `core/src/nginx.rs` — `challenges_vid.map` + map de `$guaita_challenged_vid` (+ variante panel),
  quitar `profiles.map`/`$guaita_profile_blocked`, nueva firma de `apply_bans`, tests de render.
- `core/src/server.rs` — emisión de `guaita_vid` en `challenge_gate`, pase con vid, API
  `/api/challenges` con visitante, retiro de `/api/profiles`, `bans_loop`.
- `core/src/notify.rs` — quitar `profile_ban`.
- `core/tests/data_plane.rs` — casos de reto por visitante, vecino del NAT intacto, escalada
  `challenge, challenge, ip`, emisión de vid en host rápido.
- `panel/` — `types/hosts.ts`, `types/rules.ts`, `utils/ban.ts`, `components/HostBan.vue`,
  `components/HostActions.vue`, `pages/firewall.vue`, `pages/hosts/index.vue`,
  `pages/hosts/[id].vue`, `i18n/locales/{es,en}.json`.
- `docs/deployment.md`, `AGENTS.md`, `site/docs/{rules,bans,api,hosts}.html`.

## Pruebas y compuertas

- `cargo test` (unitarios + `data_plane`) dentro del contenedor de dev, `cargo fmt --check` y
  `cargo clippy --all-targets -- -D warnings`.
- `nginx -t` sobre el render real con `challenges_vid.map` y sin `profiles.map`.
- `npx nuxi typecheck` y `npm run generate` de la panel.
- Casos mínimos que deben quedar verdes:
  - Host rápido, petición sin cookie que cruza el umbral → 418, la página trae `guaita_vid`; el
    POST resuelto devuelve 303 con `guaita_vid` y `guaita_pass`.
  - Siguiente golpe con el `vid` → reto por visitante; otra persona tras la misma IP con otro
    `vid` (o con pase) no ve el 418.
  - Escalera `challenge, challenge, ip`: tercer golpe → ban por IP; escalera `challenge` × 3 →
    nunca hay ban por IP.
  - Pase con `vid` de otro o desde otra IP no vale.
  - Un `hosts.json` con `ban_steps: ["challenge","profile","ip"]` queda en
    `["challenge","challenge","ip"]` y no produce ningún `ProfileBan`.
  - `profiles.json` presente al arrancar se borra y no se vuelve a escribir.

## Riesgo conocido

- Un cliente sin cookie detrás de un NAT (script) sigue recibiendo reto por IP hasta que se le
  caduca el `ttl`; en cuanto resuelve, se le emite `vid` y su propio reto queda independiente. Es
  el mismo comportamiento que hoy, pero ahora el primer reto entrega identidad.
- El reto no sirve para peticiones no-HTML (mismo límite que Cloudflare documenta); con la
  escalera en solo-retos, un API cliente sin IP ban queda en HTML. Queda documentado en la tabla de
  pasos.
