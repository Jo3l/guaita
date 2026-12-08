# Fase 2 — Firewall y comparativa con otros paneles

> Documento de decisiones. La comparativa está hecha leyendo los README y catálogos de los cuatro
> proyectos citados (diciembre 2026); la columna de Guaita, leyendo este repositorio.

## Comparativa

| Área | Guaita | frp-manager | rpmgr | container-router-manager | Cloudflare-WAF-Expressions |
|---|---|---|---|---|---|
| HTTP por hostname | ✅ hosts, alias, `location` con prefijo/exacto | ✅ túneles http/https | ✅ hostname + path más largo, cabeceras | — | — |
| TCP/UDP crudo | ✅ streams (100, balanceo, PROXY protocol) | ✅ tcp/udp/tcp+udp/rangos | ✅ pool de puertos por gateway group | solo puertos publicados de Docker | — |
| TLS terminado + ACME | ✅ HTTP-01, subidos, autofirmados | ✅ (certificados del túnel) | ✅ HTTP-01, TLS-ALPN, DNS-01 con Cloudflare | — | — |
| TLS passthrough (SNI) | — | parcial | ✅ | — | — |
| Varios upstreams | ✅ round robin + backup, caída pasiva | — | ✅ pesos, prioridad, failover | — | — |
| Health checks activos | — | — | ✅ (fase 2) | — | — |
| Exponer sin abrir puertos | ✅ Cloudflare Tunnel supervisado | ✅ (es frp) | ✅ mTLS con conectores | — | — |
| Registros DNS gestionados | — | — | ✅ Cloudflare (fase 2) | — | — |
| Reglas sobre tráfico/log con dry-run | ✅ motor propio, escalada de bans | — | — | — | ✅ (expresiones WAF fijas) |
| Ban manual con TTL | ✅ | ✅ (IP/red/AS, allow-only) | — | ✅ (política CIDR) | — |
| Allow/deny por host | ✅ access lists (CIDR + basic auth) | ✅ allow-only o bloqueo | ✅ políticas reutilizables | ✅ por puerto publicado | — |
| Firewall en el kernel (nft) | — (fase 2) | ✅ nftables antes del NAT de Docker | parcial (ufw para pools, fase 2) | ✅ motor con apply/rollback y `conntrack` kill | — |
| Feed de IPs baneadas | ✅ **implementado** | ✅ publica a lista comunitaria | — | — | ✅ empuja a Cloudflare Lists |
| Sink a firewall externo / CDN | — (siguiente) | — | — | — | ✅ Listas + regla WAF |
| Listas comunitarias entrantes | — | ✅ opcionales | — | — | ✅ SniffCat / AbuseIPDB con confianza |
| TOTP | ✅ | — | — | — | n/a |
| Passkeys | ✅ | ✅ | — | — | n/a |
| OIDC / SSO | — | ✅ con roles por grupos | — | — | n/a |
| Roles | admin / viewer | admin / operator / viewer + permisos e instancias | orgs, miembros, auditoría | admin / operator / viewer | n/a |
| Basic auth por servicio | ✅ | — | ✅ argon2id | — | n/a |
| Logs en vivo | ✅ logs + flows | ✅ WebSocket/SSE con filtro | parcial | — | n/a |
| Métricas | ✅ Prometheus (`/api/metrics`) + histórico | — | — | ✅ RX/TX por contenedor | n/a |
| Notificaciones (webhook, ntfy, Telegram) | — | ✅ | — | — | n/a |
| Actualizaciones gestionadas | — | ✅ SHA-256 + firma | ✅ OTA firmado (fase 2) | — | ✅ script de sincronización |
| Vista previa / rollback de cambios | ✅ historial con vuelta atrás, `nginx -t` | validación TOML | ✅ preview de ruta | ✅ apply/rollback | n/a |
| Topología interactiva | — | — | — | ✅ | n/a |
| WireGuard / VPN | — | — | privados (fase 2/3) | ✅ | n/a |
| Integración Docker | — | ✅ detecta contenedores | — | ✅ | n/a |
| Multi-nodo | — | varias instancias frps/frpc | ✅ gateways + conectores | — | n/a |

## Estado

- ✅ **Feed de bans** (formato texto, `ipset`, `nft`, JSON, con `ETag` y token propio).
- ✅ **Sección Firewall** (la antigua *Blocked IPs*, con alias `/blocked`).
- ✅ **Avisos**: webhook firmado (HMAC-SHA256), ntfy y Telegram, más un vigilante para certificados,
  túnel y configuración rechazada.
- ✅ **Bans en el kernel** (nftables, opt-in, con guardia de exposición y botón de pánico).
- ✅ **Cloudflare Lists** (sincronización con la lista del edge, escrituras agrupadas).
- ✅ **Listas comunitarias entrantes** (IPsum / CINS / AbuseIPDB, en seco por defecto, umbral, etiqueta
  `community:` para levantarlas de golpe).
- ✅ **Rol `operator`** (gestiona el servidor; las cuentas y los tokens siguen siendo del `admin`).
- Siguiente: OIDC, streams con endpoint público, health checks activos.

## Qué copiar, en este orden

1. **Feed de bans** — hecho (ver `docs/deployment.md`). Es la forma barata de que cualquier firewall
   aplique la lista: formato de texto plano (Spamhaus DROP), `ipset`, `nft` y JSON, con caducidad.
2. **Sección Firewall** — hecho el renombrado (la antigua *Blocked IPs*). Dentro: la lista, el feed y
   los *sinks*.
3. **Sink local con nft** — `table inet guaita`, set con `timeout`, solo puertos públicos, solo IPs
   públicas (nunca administración). Requiere `NET_ADMIN` + `nft` en la imagen y negarse a activarse
   con túnel o CDN delante (bloquearíamos al proxy). Mejor nft que iptables+ipset: caducidad y
   transacción atómica; el formato `ipset` del feed ya cubre a los demás.
4. **Sink Cloudflare** — solo las **Listas** (≤10.000 entradas, plan gratuito) y una regla
   `ip.src in $guaita_banned`. No copiar la biblioteca de expresiones WAF: son reglas por zona que
   envejecen mal y cambiarían el comportamiento de un sitio que no es nuestro.
5. **Notificaciones** — webhook genérico + ntfy/Telegram, sobre el bus de eventos que ya existe:
   ban aplicado, certificado a punto de caducar, host caído, nginx que no aplica, túnel parado, disco.
   Es el hueco operativo más grande y lo más barato de cerrar.
6. **Health checks activos** (rpmgr) — hoy el balanceo es pasivo (`DOWN_FOR`). Un check TCP/HTTP por
   upstream, con 2 de 3 para no hacer flapping, y el estado en Hosts.
7. **Preview del `nginx.conf`** — ya renderizamos y guardamos historial; falta enseñar el diff antes
   de aplicar. Barato y da la sensación de control que vende rpmgr.
8. **UX de Streams** (frp-manager) — endpoint público visible (`host:puerto → destino`), choque de
   puertos antes de aplicar, TCP+UDP en una entrada, rangos, pausar sin borrar.
9. **Rol `operator`** — mutar hosts/streams sin tocar cuentas ni seguridad. OIDC después.
10. **Comunidad entrante** (CAPI/AbuseIPDB/Spamhaus) — opcional y con umbral de confianza, en dry-run
    primero. Nunca por defecto: el usuario prefiere control manual.

## Qué no copiar

- Biblioteca de expresiones WAF de Cloudflare como si fuera nuestra configuración.
- Multi-nodo (gateways/conectores) y el modelo frp: Guaita es un servidor, no una flota.
- Motor de rutas y NAT66 de DRM: fuera del alcance de "un servidor con varios proyectos detrás".
- Publicar nuestras IPs baneadas a listas comunitarias (privacidad y ruido).
- Integración Docker por socket: quien controla el socket controla el host. Si algún día se hace, con
  proxy de solo lectura y opt-in explícito.
