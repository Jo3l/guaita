# ADR 0003 — Configuración avanzada: snippet nginx validado contra el binario real

- **Estado:** propuesto
- **Fecha:** 2026-11-25
- **Relacionado:** ADR 0002

## Contexto

El panel debe permitir directivas nginx arbitrarias por host. La tentación es imitar a NPM: un
`<textarea>` que se inserta en el `server{}` y se guarda. Eso produce tres fallos conocidos:
el usuario no sabe contra qué versión escribe, el error de `nginx -t` apunta a un fichero
generado con numeración distinta, y un snippet con llaves desbalanceadas puede inyectar
configuración global que afecte a otros vhosts.

## Decisión

1. **La verdad es `nginx -t`**, ejecutado por el core contra el binario que está en la imagen.
   No se escribe ningún parser semántico propio.
2. **Editor CodeMirror 6** con el modo nginx de `@codemirror/legacy-modes` (MIT), validación en
   vivo con debounce y errores mapeados a la línea del snippet.
3. **La versión de nginx y sus módulos son visibles** en el editor y en cada vhost
   (`nginx -v`, `nginx -V`).
4. **Aislamiento previo**: balance de llaves, prohibición de `server`/`http`/`stream`/`events`
   a nivel superior, y verificación de que el número de bloques `server{}` coincide con el de
   hosts activos.
5. **Historial por host** con diff y rollback.
6. **Preflight de actualización**: antes de cambiar de imagen, todos los vhosts se validan con
   el binario nuevo; si alguno falla, la actualización se detiene y se listan los afectados.

## Consecuencias

- Positivas: el usuario puede copiar snippets de cualquier sitio sabiendo contra qué versión
  los pega; un snippet roto no tumba el proxy ni otros hosts; actualizar deja de ser una ruleta.
- Negativas: ~1 semana extra de desarrollo; el editor añade ~120 KB al bundle del panel.
- Descartado: parser propio (mentiría antes que nginx), editor visual completo (producto
  distinto), y aceptar snippets sin aislamiento (el fallo clásico de NPM).
