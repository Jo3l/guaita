# ADR 0004 — Stack: Rust in the core, TypeScript in the panel

- **Status:** decided (2026-11-25)
- **Related:** ADR 0002

## Context

The product must run in a RouterOS container with 256 MB–1 GB of RAM shared with
RouterOS itself. In that same container live nginx (~10–20 MB RSS) and the core, which also
keeps flows in memory. There was a preference for Node/TypeScript for convenience.

## Decision

- **Core: Rust.** Static musl binary, no runtime, no GC.
- **Panel: TypeScript + Nuxt 3 in SPA mode.** It is compiled to static files (`nuxt generate`); there is no
  Node at runtime.
- **Go** remains a documented alternative if the core is maintained by someone who does not write
  Rust: +10–15 MB RSS, same packaging model.
- **Node as the core server: rejected.** Not out of preference: it does not fit.

## Reasons (measurements and budgets)

| Metric | Rust | Node/TS | Go |
|---|---|---|---|
| RSS at rest | 12–25 MB | 60–120 MB | 20–35 MB |
| Startup | < 50 ms | 300–800 ms + JIT | < 50 ms |
| Image | 15–20 MB | ~130 MB + `node_modules` | 20–30 MB |
| Multi-arch | static musl armv7/arm64 | heavy armv7, armv5 impossible | static |
| GC pauses | none | yes | yes |

The router budget is 30–50 MB for the whole set; Node consumes that figure just to
start. Docker does not reduce that consumption: it shares the host's RAM.

## Consequences

- Positive: it fits on the target hardware; instant startup; small image; smaller
  update surface (no `node_modules` or runtime to patch).
- Negative: Rust learning curve; the panel and the core are two languages; type discipline
  has to be maintained in the API (compensated by generating the TS client from OpenAPI).
- Mitigation: the panel client is generated from the core's OpenAPI schema, so the
  contract lives in a single place.
