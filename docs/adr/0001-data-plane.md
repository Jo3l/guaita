# ADR 0001 — Data plane: native Rust with optional nginx in front

- **Status:** **superseded** by `0002-nginx-on-the-path.md` (2026-11-25)
- **Date:** 2026-11-25
- **Context:** guaita must run on RouterOS (ARM, 128 MB–1 GB), Docker and systemd, and at the
  same time offer traffic inspection, rewriting and anti-abuse.

## Decision

The data plane is a **Rust process of our own** with a `gateway/` module. nginx
is **optional as a front** on hosts with resources, via `proxy_pass` to guaita and
trusting `X-Forwarded-*` only from declared CIDRs.

## Reasons

1. **Footprint:** a static binary of ~16 MB and 30–60 MB RSS fits on RouterOS; Node+nginx+certbot
   (~250 MB RSS) does not.
2. **Inspection on the path:** bodies, breakpoints and rewriting require being inside the
   flow. nginx OSS cannot (`mirror` discards responses; njs forces buffering and does not cover
   WS/gRPC).
3. **A single process:** RouterOS offers no compose or usable netfilter; blocking must
   live in the proxy or be pushed to the router.
4. **Reuse:** 80 % of the observation engine already exists and is tested.

## Consequences

- **Positive:** trivial deployment, multi-arch, low cost per request, complete
  inspection features.
- **Negative:** GPL-3.0 licence for the whole product; maintaining a fork; there is no
  direct compatibility with `nginx.conf`; the client's TLS fingerprint is lost in sidecar
  mode.
- **Mitigations:** nginx config exporter; upstream PRs for the abstractions used;
  sidecar mode for whoever needs nginx's static files/HTTP/3.

## Alternatives considered

- **nginx as the single plane:** does not meet inspection or footprint (report §5, §8-B).
- **Caddy + Go module:** rewriting the inspection engine (6–9 months) and a larger footprint (§8-C).
- **Compose with a conventional proxy panel + sidecar:** does not meet "any environment" (§8-D).

## Review

It is reviewed if F0 shows that (a) the binary does not drop below 60 MB RSS, (b) armv7/arm64 does
not compile statically, or (c) performance on an RB5009 is < 50 % of nginx. In that case, §8-C is
re-evaluated.
