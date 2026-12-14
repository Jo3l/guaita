# Varias políticas de país, y una vista de lo que le pasa a una petición

> Estado: en curso (v0.1.5). Rebanadas 1 y 2 hechas; 3 y 4 en la misma tanda.

## El problema

Dos, y solo el primero es de capacidad.

1. **El país es una sola decisión por host.** `CountryPolicy` tiene `mode` + `list` + `action`
   (`core/src/hosts.rs:302`), así que un hostname no puede bloquear Rusia y retar Italia a la vez —
   que es el caso normal: cerrar lo que no te interesa, retar lo dudoso y dejar pasar lo tuyo. La
   alternativa de un host por regla no existe, porque un hostname es un host.
2. **"¿Qué le pasa a una petición a este host?" no se puede contestar desde el panel.** La respuesta
   está repartida entre cinco pestañas y dos mapas en `http{}`, y el orden importa: un ban corta
   antes que la política de país, que corta antes que la lista de acceso, que corre antes que los
   límites de la `location`. Hoy eso se lee en el `nginx.conf` generado.

## La decisión

1. `Host.countries` pasa a ser una **lista** de políticas, cada una con su modo, sus códigos y su
   acción. El formato viejo (un objeto) se sigue leyendo como una lista de uno, así que ningún
   `hosts.json` se rompe y ningún cliente viejo deja de funcionar.
2. Una pestaña **Respuestas** por host, de **lectura**: el orden real que aplica nginx, qué corta
   cada capa, con qué código y dónde se edita. No duplica editores —los formularios tienen
   semánticas de guardado distintas: switch que guarda al cambiar, formulario con Save, listas con
   validación de red— y se construye con los datos que la página del host ya carga, así que no
   puede quedarse desfasada.

## Modelo

- `pub countries: Vec<CountryPolicy>`, `#[serde(default, deserialize_with = "one_or_many")]`:
  un objeto se convierte en `vec![objeto]`, una lista se toma tal cual, `null`/ausente en vacío.
- `normalize_countries` se aplica a **cada** política: mayúsculas, dedup, códigos de dos letras, y
  `mode: off` cuando la lista queda vacía.
- **Máximo 8 políticas** por host (`MAX_COUNTRY_POLICIES`): el render emite dos `map` por política y
  la validación lo dice en vez de dejar veinte `if` en un `server{}`.
- `allow` falla cerrado y `block` falla abierto, como hoy. Combinar una `allow` con una `block` en el
  mismo host deja fuera todo lo que no esté en la lista blanca: se permite y el panel lo avisa, no se
  prohíbe, porque una lista blanca con una excepción es un caso legítimo.

## Render

- Numeración `guaita_country_{host}_{policy}_hit` / `_cut`. `geo $guaita_country` sigue emitiéndose
  **una vez** y `countries.map` se escribe con la **unión** de los códigos de todas las políticas de
  todos los hosts habilitados (`server.rs:415`).
- Un `if (..._cut) { return 403|418; }` por política, en el mismo punto que hoy: después de los bans
  y del reto pendiente, antes de la lista de acceso.
- La exención del ACME (`$guaita_acme_path`) entra en **cada** composición `map`, o una lista
  blanca rompe cada renovación.
- `challenge` sigue necesitando un proxy al que entregar la petición: en hosts que responden con
  `return` y en los gRPC esa política cae a `403`.

## Panel

- **General → Países**: de un selector a una lista de políticas con añadir y quitar; cada fila lleva
  modo, códigos (texto, se normaliza al guardar) y acción. Se guarda con el Save del formulario,
  como el resto del host.
- **Respuestas** (pestaña nueva): tabla de capas en el orden real, con el valor efectivo de cada
  una —ban por IP, ban por visitante, reto, país, lista de acceso, límites, reglas del core,
  mTLS/ForwardAuth— y un enlace a la pestaña que la edita. Las capas que no aplican al host se
  muestran apagadas y con el motivo (sin inspección, sin usuarios, sin límites).
- i18n es/en con paridad de claves.

## Rebanadas

1. **Core**: modelo `Vec<CountryPolicy>`, render numerado, `countries.map` con la unión, validación y
   límite, normalización por política. Tests de render: una política, dos con acciones distintas,
   `allow`+`block`, ACME exento, `challenge` en host con `return`.
2. **Panel, editor**: tipos, formulario de lista, i18n, aviso de `allow`+`block`.
3. **Panel, Respuestas**: pestaña de lectura con el orden y los valores efectivos.
4. **Docs**: `AGENTS.md` (invariante del render), `docs/deployment.md` (receta de operador con el
   ejemplo RU/IT) y este plan.

## Archivos

- `core/src/hosts.rs`: `CountryPolicy` en lista, `one_or_many`, `normalize_countries`,
  `MAX_COUNTRY_POLICIES`, `HostPatch.countries`.
- `core/src/nginx.rs`: `country_hosts` con políticas, `if` por política, tests.
- `core/src/server.rs`: validación al guardar, unión de códigos para el mapa.
- `panel/pages/hosts/[id].vue` + `panel/components/*`: editor de la lista y pestaña Respuestas.
- `panel/types/hosts.ts`, `panel/i18n/locales/{en,es}.json`.
- `docs/deployment.md`, `AGENTS.md`.

## Lo que deja comprobado

- `cargo test`: **334** unitarios + **53** de plano de datos, con los casos nuevos de la lista (un
  `hosts.json` con el objeto viejo se lee como lista de uno; la fila vacía se cae, la duplicada
  también, y el tope de ocho se respeta; dos políticas en un host emiten `403` y `418` con la
  exención de ACME en cada una, y `geo $guaita_country` sigue saliendo una sola vez).
- `cargo fmt --check` y `clippy --all-targets -- -D warnings` limpios; `nuxi typecheck` limpio y
  `npm run generate` con las 17 rutas.
- En el contenedor de dev, dos políticas guardadas desde el formulario (RU→`403`, IT→`418`) llegan a
  `/data/nginx/nginx.conf` como `guaita_country_1_0_*` y `guaita_country_1_1_*`, con sus dos pares
  de `map`, sus dos `if` y el ACME exento en ambos; `nginx -t` pasa y
  `expected_version == served_version` con `reload_error: null`, o sea reload de verdad.
- La pestaña **Respuestas** lee el host de dev: nueve capas en el orden de nginx con su valor
  efectivo (11 bans por IP, 7 reglas del core) y un botón a la pestaña que manda en cada una.

**No probado en vivo**: el corte real por país sobre una petición (`403`/`418`) con dos políticas
activas. Necesita una tabla de rangos cargada y reiniciar el contenedor de dev, y el reinicio quedó
sin aprobación. El render sí está comprobado con `nginx -t` y los tests; el corte por país en sí es
comportamiento que ya existía y no cambia con la lista.
