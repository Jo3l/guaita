# Guaita

Proxy inverso gestionado con panel web, inspección de tráfico por host y anti-abuso.
nginx en el camino de datos; núcleo propio en Rust. Todo el producto es **GPL-3.0-only**.

> Estado: **MVP funcional**. Proxy, panel, certificados con ACME, reglas, bans, listas de
> acceso y proxies TCP/UDP. Para producción hay imagen multi-arquitectura; ver
> [`docs/despliegue.md`](docs/despliegue.md).

## Documentos

| Documento | Contenido |
|---|---|
| [`docs/despliegue.md`](docs/despliegue.md) | Imagen, RouterOS (ARM 32 bits), variables, `/data` y actualización |
| [`docs/INFORME.md`](docs/INFORME.md) | Informe v2: requisitos, análisis de wirust/NPM/TransMule, arquitectura, licencia, nombres, riesgos |
| [`docs/plans/2026-11-25-mvp.md`](docs/plans/2026-11-25-mvp.md) | Plan de implementación (fases 0–3 en detalle) |
| [`docs/adr/0002-nginx-en-el-camino.md`](docs/adr/0002-nginx-en-el-camino.md) | Decisión vigente: nginx delante, core propio, UI portada de TransMule |
| [`docs/adr/0005-licencia-gpl-3.md`](docs/adr/0005-licencia-gpl-3.md) | Licencia GPL-3.0-only para todo el producto |
| [`docs/adr/0003-configuracion-avanzada.md`](docs/adr/0003-configuracion-avanzada.md) | Snippet nginx validado contra el binario real, versión visible, historial y preflight |
| [`docs/adr/0004-stack-rust-y-typescript.md`](docs/adr/0004-stack-rust-y-typescript.md) | Rust en el core, TypeScript en el panel; Node no se ejecuta en producción |
| [`docs/adr/0001-plano-de-datos.md`](docs/adr/0001-plano-de-datos.md) | Decisión anterior, sustituida |

## La idea en cuatro líneas

1. **nginx** termina TLS, sirve estáticos y aplica la configuración real por host. El snippet
   avanzado se edita en CodeMirror 6 y se valida en vivo con `nginx -t`, con la versión y los
   módulos a la vista, historial con rollback y preflight antes de actualizar la imagen.
2. **core** (Rust) va detrás por socket Unix: ve el HTTP completo, guarda flujos por host,
   aplica reglas y bloquea.
3. **panel** Nuxt 3 SPA, con los componentes `S*` y los temas tron/sark/florida portados de TransMule.
4. **bans** en el core, en nginx (`geo` + recarga en lote) y, en RouterOS, en el firewall del
   router por address-list.

## Decisiones pendientes

Ver §23 del informe: nombre (**Guaita** recomendado), inspección por defecto, soporte armv5 y
momento de los streams L4.

## Desarrollo

```bash
./dev.sh            # levanta nginx + core y el panel en :3000 (Ctrl-C para todo)
./dev.sh net        # interfaces y IP de LAN detectadas
./dev.sh logs core  # logs del contenedor
./dev.sh shell      # shell dentro del contenedor (nginx + cargo)
./dev.sh down       # para y elimina el contenedor, conserva data/
./dev.sh status     # estado del contenedor + salud del core
./dev.sh reset      # borra contenedor, volúmenes de cargo y data/dev
```

| URL | Qué es |
|---|---|
| `http://127.0.0.1:8090/admin/` | panel a través de nginx (la ruta de producción) |
| `http://127.0.0.1:3000/admin/` | panel directo con HMR |
| `http://127.0.0.1:8091/` | hosts gestionados (cada uno por su `Host`; `dev.guaita.local`) |
| `http://127.0.0.1:3080/api/health` | API del core (solo loopback) |

Desde otro dispositivo de la LAN, `./dev.sh net` da la IP con la que entrar
(`http://192.168.x.x:8090/admin/`). Detalles en
[`docs/adr/0006-entorno-de-desarrollo.md`](docs/adr/0006-entorno-de-desarrollo.md).

## Licencia

**GPL-3.0-only**, decidido (ver [`LICENSE`](LICENSE) y ADR 0005). El panel porta el código de
TransMule —misma licencia, mismo licenciante—, y el core se escribe desde cero en Rust. nginx es
el único componente de terceros en ejecución. Código AGPL (nginx-ui, pangolin) queda fuera.
