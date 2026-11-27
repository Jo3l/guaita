# ADR 0005 — Licencia GPL-3.0-only para todo el producto

- **Estado:** aceptado
- **Fecha:** 2026-11-25
- **Sustituye en parte a:** ADR 0002 (que fijaba MIT)
- **Relacionado:** ADR 0004 (stack)

## Contexto

El ADR 0002 fijó **MIT** porque las dos fuentes de reutilización (wirust y TransMule) son
GPL-3.0, y "escribir desde cero" obligaba a reescribir la UI. Con el proyecto ya encaminado:

- El panel es el mismo código que el de TransMule, del que somos autores: mantener dos licencias
  solo obliga a reescribir 17 componentes (~950 LOC) y a vigilar a mano que no divergan.
- Guaita se distribuye como imagen Docker/binario para RouterOS y systemd. No se embebe en
  productos propietarios de terceros ni se ofrece como librería.
- La preferencia por MIT era una precaución genérica, no un requisito de negocio.

## Decisión

1. Todo el repositorio (`core/` y `panel/`) es **GPL-3.0-only**; el texto completo está en
   `LICENSE`.
2. Se puede **portar** código de TransMule tal cual (componentes `S*`, temas, composables) y de
   terceros compatibles con GPLv3 (`wirust` GPL-3.0-only, `acme.sh` GPL-3.0).
3. Sigue prohibido: **AGPL-3.0** (`nginx-ui`, `pangolin`) y **GPL-2.0-only** (`fail2ban`), por
   incompatibilidad de licencias.
4. El core sigue siendo propio: no se adapta el motor de wirust por **diseño**, no por licencia.

## Consecuencias

- **Positivas:** desaparece la reescritura de la UI (~1 semana y el riesgo de divergencia
  visual); un arreglo en un `S*` sirve en los dos productos; se pueden tomar piezas sueltas de
  proyectos GPL-3.0 si alguna vez conviene.
- **Negativas:** no se puede distribuir guaita dentro de software propietario; cada binario
  entregado obliga a ofrecer la fuente correspondiente; hay que mantener `LICENSE` y cabeceras
  SPDX en los ficheros nuevos.
- **Mitigación:** la imagen publica el tag de commit exacto con el que se construyó; los
  ficheros portados conservan su cabecera de copyright.
- **Titularidad:** el copyright es nuestro, así que una relicencia futura (p. ej. doble licencia
  comercial) sigue siendo posible mientras no entren contribuciones externas sin CLA.

## Alternativas descartadas

- **MIT + reescribir la UI:** ~1 semana de trabajo y divergencia permanente a cambio de una
  libertad comercial que hoy no se usa.
- **Doble licencia (core MIT, panel GPL):** el producto se distribuye como un solo artefacto;
  separar licencias complica la distribución y no aporta, porque el core no se usa por separado.
- **Fork GPL de wirust:** la licencia ya no lo impide, pero su motor está construido alrededor de
  `CONNECT` y no tiene tabla de vhosts (§3 del informe).
