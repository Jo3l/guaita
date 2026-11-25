# ADR 0001 — Plano de datos: Rust nativo con nginx opcional delante

- **Estado:** **sustituido** por `0002-nginx-en-el-camino.md` (2026-11-25)
- **Fecha:** 2026-11-25
- **Contexto:** rewirust debe correr en RouterOS (ARM, 128 MB–1 GB), Docker y systemd, y a la
  vez ofrecer inspección de tráfico, reescritura y anti-abuso.

## Decisión

El plano de datos es un **proceso Rust propio** (fork de wirust + módulo `gateway/`). nginx
es **opcional como frontal** en hosts con recursos, mediante `proxy_pass` a rewirust y
confianza en `X-Forwarded-*` solo desde CIDR declarados.

## Motivos

1. **Huella:** un binario estático de ~16 MB y 30–60 MB RSS cabe en RouterOS; Node+nginx+certbot
   (~250 MB RSS) no.
2. **Inspección en el camino:** cuerpos, breakpoints y reescritura exigen estar dentro del
   flujo. nginx OSS no puede (`mirror` descarta respuestas; njs obliga a bufferizar y no cubre
   WS/gRPC).
3. **Un solo proceso:** RouterOS no ofrece compose ni netfilter utilizable; el bloqueo debe
   vivir en el proxy o empujarse al router.
4. **Reaprovechamiento:** el 80 % del motor de observación ya existe y está probado.

## Consecuencias

- **Positivas:** despliegue trivial, multi-arch, coste por petición bajo, funciones de
  inspección completas.
- **Negativas:** licencia GPL-3.0 para todo el producto; mantenimiento de un fork; no hay
  compatibilidad directa con `nginx.conf`; el fingerprint TLS del cliente se pierde en modo
  sidecar.
- **Mitigaciones:** exportador de config nginx; PRs upstream de las abstracciones usadas;
  modo sidecar para quien necesite estáticos/HTTP/3 de nginx.

## Alternativas descartadas

- **nginx como plano único:** no cumple inspección ni huella (informe §5, §8-B).
- **Caddy + módulo Go:** reescribir el motor de inspección (6–9 meses) y mayor huella (§8-C).
- **Compose con NPM + sidecar:** no cumple "cualquier entorno" (§8-D).

## Revisión

Se revisa si F0 demuestra que (a) el binario no baja de 60 MB RSS, (b) armv7/arm64 no compila
estático, o (c) el rendimiento en RB5009 es < 50 % de nginx. En ese caso, se reevalúa §8-C.
