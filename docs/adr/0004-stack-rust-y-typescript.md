# ADR 0004 — Stack: Rust en el core, TypeScript en el panel

- **Estado:** decidido (2026-11-25)
- **Relacionado:** ADR 0002

## Contexto

El producto debe correr en un contenedor de RouterOS con 256 MB–1 GB de RAM compartida con el
propio RouterOS. En ese mismo contenedor conviven nginx (~10–20 MB RSS) y el core, que además
guarda flujos en memoria. Había preferencia por Node/TypeScript por comodidad.

## Decisión

- **Core: Rust.** Binario estático musl, sin runtime, sin GC.
- **Panel: TypeScript + Nuxt 3 en modo SPA.** Se compila a estáticos (`nuxt generate`); no hay
  Node en ejecución.
- **Go** queda como alternativa documentada si el core lo mantiene alguien que no escribe
  Rust: +10–15 MB de RSS, mismo modelo de empaquetado.
- **Node como servidor del core: descartado.** No por preferencia: no cabe.

## Motivos (medidas y presupuestos)

| Métrica | Rust | Node/TS | Go |
|---|---|---|---|
| RSS en reposo | 12–25 MB | 60–120 MB | 20–35 MB |
| Arranque | < 50 ms | 300–800 ms + JIT | < 50 ms |
| Imagen | 15–20 MB | ~130 MB + `node_modules` | 20–30 MB |
| Multi-arch | musl estático armv7/arm64 | armv7 pesado, armv5 imposible | estático |
| Pausas GC | ninguna | sí | sí |

El presupuesto del router es de 30–50 MB para el conjunto; Node consume esa cifra solo para
arrancar. Docker no reduce ese consumo: comparte la RAM del host.

## Consecuencias

- Positivas: cabe en el hardware objetivo; arranque instantáneo; imagen pequeña; menor
  superficie de actualización (no hay `node_modules` ni runtime que parchear).
- Negativas: curva de Rust; el panel y el core son dos lenguajes; hay que mantener disciplina
  de tipos en la API (se compensa generando el cliente TS desde OpenAPI).
- Mitigación: el cliente del panel se genera desde el esquema OpenAPI del core, así el
  contrato queda en un solo sitio.
