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
| [`docs/adr/0003-configuracion-avanzada.md`](docs/adr/0003-configuracion-avanzada.md) | Snippet nginx validado contra el binario real, versión visible, historial y preflight |
| [`docs/adr/0001-plano-de-datos.md`](docs/adr/0001-plano-de-datos.md) | Decisión anterior, sustituida |

## La idea en cuatro líneas

1. **nginx** termina TLS, sirve estáticos y aplica la configuración real por host. El snippet
   avanzado se edita en CodeMirror 6 y se valida en vivo con `nginx -t`, con la versión y los
   módulos a la vista, historial con rollback y preflight antes de actualizar la imagen.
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

**MIT**, decidido. Todo el producto se escribe desde cero: no se copia código ni plantillas de
wirust, Nginx Proxy Manager ni TransMule (los dos primeros por licencia; las plantillas de NPM
por coherencia con "desde cero"). nginx es el único componente de terceros en ejecución.
