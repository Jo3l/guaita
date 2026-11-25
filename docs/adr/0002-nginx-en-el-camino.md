# ADR 0002 — nginx en el camino de datos y núcleo propio con licencia MIT

- **Estado:** propuesto
- **Fecha:** 2026-11-25
- **Sustituye a:** ADR 0001 (Rust nativo con nginx opcional)

## Contexto

Tres requisitos nuevos respecto a la v1 del informe:

1. El panel debe permitir **configuración específica de nginx por host**, como Nginx Proxy
   Manager.
2. El panel se construye en **Nuxt 3 reutilizando la UI de TransMule**.
3. Hay preferencia por **MIT** si el producto se escribe desde cero.

Dos hechos comprobados en el código:

- wirust es `GPL-3.0-only`.
- TransMule es `GPL-3.0`.

## Decisión

1. **nginx es el plano de datos**: termina TLS, sirve HTTP/3, estáticos y caché, y aplica la
   configuración avanzada real. Se genera su configuración desde el modelo, con `nginx -t`
   antes de aplicar y rollback.
2. **El núcleo ("core") se escribe desde cero en Rust con licencia MIT** y se coloca como
   upstream de nginx por socket Unix: es donde viven la captura por host, las reglas y el
   anti-abuso.
3. **El panel es un SPA Nuxt 3** (sin SSR) cuyos componentes se **reescriben** con la misma API
   visual que los `S*` de TransMule; no se copia código GPL.
4. Se reutilizan las **plantillas y el modelo de Nginx Proxy Manager** (MIT) como base de la
   generación de configuración.

## Motivos

- **Fidelidad de configuración:** si el usuario escribe nginx, tiene que haber nginx debajo.
  Emular un subconjunto convierte cada snippet copiado en un fallo nuestro.
- **Licencia:** MIT exige no copiar ni wirust ni TransMule. El coste de reescribir la UI es
  ~1 semana; el del motor, ~4–5 meses, que es el precio de no heredar GPL.
- **Ahorro de trabajo:** con nginx delante no hay que escribir terminación TLS, ACME-servidor,
  estáticos, caché, límites ni HTTP/3. La diferencia con el fork GPL baja a ~6 semanas.
- **Encaje con RouterOS:** dos procesos (nginx + core) suman 30–50 MB RSS, viable en 256 MB;
  Node/Python/certbot no lo eran.

## Consecuencias

- **Positivas:** paridad real con NPM; el core se concentra en lo diferencial; licencia MIT;
  rendimiento de nginx sin inspección (`inspect: off` por host).
- **Negativas:** un salto extra por petición en hosts inspeccionados; se pierde JA3/JA4; hay
  dos procesos y una fuente de verdad que solo el core puede escribir.
- **Mitigaciones:** toggle por host, recarga en lote de bans, allowlist, simulador de reglas,
  `/data/nginx` gestionado solo por el core.

## Alternativas descartadas

- **Fork de wirust + nginx delante** (ADR 0001 revisado): ahorra ~6 semanas pero obliga a
  GPL-3.0-only y arrastra un motor diseñado para proxy directo.
- **Core que termina TLS sin nginx:** hay que reimplementar TLS, ACME, estáticos, caché,
  límites y un subconjunto de directivas; el resultado siempre será "casi nginx".
- **nginx + njs como colector:** sin salto extra, pero sin breakpoints, sin reescritura de
  cuerpo fiable y con captura mucho más frágil.

## Revisión

Se revisa si F0 demuestra que (a) dos procesos no caben en RouterOS, (b) la latencia añadida
supera 2 ms p95, o (c) la recarga de nginx con 200 vhosts supera 300 ms.
