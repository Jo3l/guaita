# rewirust

Proxy inverso gestionado con panel web, inspección de tráfico por host y anti-abuso.
nginx en el camino de datos; núcleo propio en Rust con licencia **MIT**.

> Estado: **propuesta**. Todavía no hay código; el análisis y el plan están en `docs/`.

## Documentos

| Documento | Contenido |
|---|---|
| [`docs/INFORME.md`](docs/INFORME.md) | Informe v2: requisitos, análisis de wirust/NPM/TransMule, arquitectura, licencia, nombres, riesgos |
| [`docs/plans/2026-11-25-mvp.md`](docs/plans/2026-11-25-mvp.md) | Plan de implementación (fases 0–3 en detalle) |
| [`docs/adr/0002-nginx-en-el-camino.md`](docs/adr/0002-nginx-en-el-camino.md) | Decisión vigente: nginx delante, core MIT, UI reescrita |
| [`docs/adr/0001-plano-de-datos.md`](docs/adr/0001-plano-de-datos.md) | Decisión anterior, sustituida |

## La idea en cuatro líneas

1. **nginx** termina TLS, sirve estáticos y aplica la configuración real por host (snippet
   incluido, validado con `nginx -t`).
2. **core** (Rust, MIT) va detrás por socket Unix: ve el HTTP completo, guarda flujos por host,
   aplica reglas y bloquea.
3. **panel** Nuxt 3 SPA, con los componentes visuales de TransMule reescritos (su código es
   GPL) y los temas tron/sark.
4. **bans** en el core, en nginx (`geo` + recarga en lote) y, en RouterOS, en el firewall del
   router por address-list.

## Decisiones pendientes

Ver §23 del informe: licencia (MIT recomendada), nombre (**Guaita** recomendado), inspección
por defecto, soporte armv5 y momento de los streams L4.

## Licencia

MIT (previsto). No se copia código de wirust ni de TransMule: ambos son GPL-3.0.
