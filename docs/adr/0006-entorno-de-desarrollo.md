# ADR 0006 — Entorno de desarrollo

- **Estado:** aceptado
- **Fecha:** 2026-11-25
- **Relacionado:** ADR 0002 (nginx en el camino), ADR 0004 (stack)

## Contexto

En producción el producto es **un contenedor** con nginx y el core; el panel son estáticos que
nginx sirve en `/admin/`. Si el entorno de desarrollo no reproduce esa forma (rutas de `/data`,
`nginx -t`, recarga, socket Unix), los fallos aparecen tarde, ya en el empaquetado de RouterOS.

A la vez hay que desarrollar rápido: core en Rust y panel en Vue, con los cambios aplicándose al
vuelo mientras la cosa corre.

## Decisión

1. **`./dev.sh` es el único punto de entrada.** Sin argumentos levanta todo y deja el panel en
   primer plano; `down`, `logs`, `shell`, `net`, `status` y `reset` cubren el resto.
2. **Un solo servicio de compose (`guaita`) con nginx dentro**, igual que producción: nginx
   instalado en la imagen, `/data` montado desde el repo y el core lanzado con
   `cargo watch -x run` sobre `core/` montado en `/src`. El binario no se hornea en la imagen de
   desarrollo: se recompila al guardar.
3. **`network_mode: host` en desarrollo.** Así el core enumera las interfaces reales de la
   máquina (`enp1s0` → `192.168.x.x`), no la `eth0` del bridge de Docker, y no hay que publicar
   puertos. En producción sigue siendo bridge + veth (RouterOS).
4. **Panel en el host con HMR** (`nuxt dev`, :3000, `baseURL: /admin/`). nginx (:8090) proxya
   `/admin/` al panel y `/admin/api/` al core, con lo que la ruta de producción se ejercita a
   diario; entrar directo por `:3000` también funciona.
5. **Plano de datos siempre por socket Unix** (`/data/guaita.sock`); la **API de administración
   es TCP en loopback** (`127.0.0.1:3080`). nginx la alcanza como `127.0.0.1:3080` y el panel
   como `/admin/api` (mismo origen, sin CORS).
6. **Descubrimiento de red en el core**: `GET /api/system/network` enumera interfaces (nombre,
   MAC, IPv4/IPv6, máscara, estado) y sugiere la IPv4 de LAN. El panel muestra esos datos y
   ofrece el enlace `http://<ip>:8090/admin/` para abrir el panel desde otro dispositivo.
7. **Puertos de desarrollo:** 3000 panel (host), 3080 API del core (loopback), 8090 panel a
   través de nginx, 8091 vhost de prueba que entra al core por el socket Unix. Producción: 80/443.

## Consecuencias

- **Positivas:** paridad de rutas y del binario de nginx; recarga en caliente real en Rust
  (~1–2 s) y en Vue (instantánea); el panel se prueba por la misma ruta que en producción; desde
  el primer día se ve la IP de LAN con la que se va a acceder.
- **Negativas:** `network_mode: host` es solo Linux (en macOS se verían las interfaces de la VM;
  se acepta: el desarrollo es Linux); la primera compilación descarga todas las dependencias;
  `target/` va en un volumen para no ensuciar el host.
- **Límite conocido:** la configuración de nginx de desarrollo es estática
  (`docker/dev/nginx.conf.tmpl`, con puertos por entorno). A partir de F2 la genera el core en `/data/nginx` y ese fichero
  desaparece.
