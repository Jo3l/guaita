# ADR 0002 — nginx on the data path and a core of our own

- **Status:** proposed
- **Date:** 2026-11-25
- **Supersedes:** ADR 0001 (native Rust with optional nginx)
- **Partly superseded by:** ADR 0005 (licence: MIT → GPL-3.0-only)

## Context

Three new requirements relative to v1 of the report:

1. The panel must allow **nginx configuration specific to each host**, like a conventional
   proxy panel.
2. The panel is built in **Nuxt 3 reusing TransMule's UI**.
3. There is a preference for **MIT** if the product is written from scratch.

One fact verified in the code:

- TransMule is `GPL-3.0`.

## Decision

1. **nginx is the data plane**: it terminates TLS, serves HTTP/3, static files and cache, and applies
   the real advanced configuration. Its configuration is generated from the model, with `nginx -t`
   before applying and rollback.
2. **The core is written from scratch in Rust** (GPL-3.0-only, ADR 0005) and sits
   as nginx's upstream over a Unix socket: it is where per-host capture, rules and
   anti-abuse live.
3. **The panel is a Nuxt 3 SPA** (no SSR) whose components are **ported** from TransMule (same
   GPL-3.0 licence, see ADR 0005).
4. **The configuration model and templates are our own**: host settings render nginx blocks
   directly, with no external template reused.

## Reasons

- **Configuration fidelity:** if the user writes nginx, there must be nginx underneath.
  Emulating a subset turns every copied snippet into a failure of ours.
- **Licence:** with GPL-3.0-only across the whole product (ADR 0005) the panel is ported rather than
  rewritten. The engine is written either way: the reference prototype does not fit by design,
  not because of the licence.
- **Saved work:** with nginx in front there is no need to write TLS termination, ACME server,
  static files, cache, limits or HTTP/3. The difference from the reference prototype drops to ~6 weeks.
- **Fit with RouterOS:** two processes (nginx + core) add up to 30–50 MB RSS, viable on 256 MB;
  Node/Python/certbot were not.

## Consequences

- **Positive:** real parity with a conventional proxy panel; the core concentrates on what is different; GPL-3.0-only licence;
  nginx performance without inspection (`inspect: off` per host).
- **Negative:** an extra hop per request on inspected hosts; JA3/JA4 is lost; there are
  two processes and a source of truth that only the core may write.
- **Mitigations:** per-host toggle, batched ban reload, allowlist, rule simulator,
  `/data/nginx` managed only by the core.

## Alternatives considered

- **Fork of the reference prototype + nginx in front** (ADR 0001 revised): saves ~6 weeks, but drags along an
  engine designed for direct proxying, with no vhost table (the licence is no longer an obstacle,
  ADR 0005).
- **Core that terminates TLS without nginx:** TLS, ACME, static files, cache,
  limits and a subset of directives all have to be reimplemented; the result will always be "almost nginx".
- **nginx + njs as collector:** no extra hop, but no breakpoints, no reliable
  body rewriting and a much more fragile capture.

## Review

It is reviewed if F0 shows that (a) two processes do not fit on RouterOS, (b) the added latency
exceeds 2 ms p95, or (c) reloading nginx with 200 vhosts exceeds 300 ms.
