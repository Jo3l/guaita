# rewirust

Proxy inverso autogestionado con panel web, inspección de tráfico y bloqueo de abusos.
Un binario estático que corre en Docker, systemd y contenedores RouterOS.

> Estado: **propuesta**. Todavía no hay código; el análisis y el plan están en `docs/`.

## Documentos

| Documento | Contenido |
|---|---|
| [`docs/INFORME.md`](docs/INFORME.md) | Análisis de wirust y Nginx Proxy Manager, restricciones de RouterOS, opciones de arquitectura, diseño, licencia, riesgos |
| [`docs/plans/2026-11-25-mvp.md`](docs/plans/2026-11-25-mvp.md) | Plan de implementación por tareas (fases 0–3 en detalle) |
| [`docs/adr/0001-plano-de-datos.md`](docs/adr/0001-plano-de-datos.md) | Decisión: Rust nativo, nginx opcional delante |

## Resumen en tres frases

1. **wirust** aporta el motor de inspección (captura, reglas, replay, WebSocket, gRPC, HAR, UI)
   pero es un proxy **directo**: no enruta por Host ni gestiona certificados reales.
2. **Nginx Proxy Manager** aporta el modelo y la UX de gestión de vhosts/certs, pero no
   inspecciona, no bloquea y no cabe en un router (~250 MB RSS).
3. **rewirust** = listener inverso nuevo sobre el motor de wirust, panel propio, ACME,
   anti-abuso con aplicación en el proxy o en el firewall del router, y nginx opcional delante.

## Decisiones pendientes

Ver §20 del informe: licencia (GPL-3.0 por el fork), nombre definitivo, UI del panel,
persistencia, alcance de streams L4 y hardware mínimo oficial.

## Licencia

A determinar. Un fork de wirust obliga a **GPL-3.0-only**.
