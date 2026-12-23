# ADR 0003 — Advanced configuration: nginx snippet validated against the real binary

- **Status:** proposed
- **Date:** 2026-11-25
- **Related:** ADR 0002

## Context

The panel must allow arbitrary nginx directives per host. The temptation is to imitate a conventional proxy panel: a
`<textarea>` that is inserted into the `server{}` and saved. That produces three known failures:
the user does not know which version they are writing against, the `nginx -t` error points at a
generated file with different line numbering, and a snippet with unbalanced braces can inject
global configuration that affects other vhosts.

## Decision

1. **The truth is `nginx -t`**, run by the core against the binary that is in the image.
   No semantic parser of our own is written.
2. **CodeMirror 6 editor** with the nginx mode from `@codemirror/legacy-modes` (MIT), live
   validation with debounce and errors mapped to the snippet's line.
3. **The nginx version and its modules are visible** in the editor and in every vhost
   (`nginx -v`, `nginx -V`).
4. **Prior isolation**: brace balance, prohibition of `server`/`http`/`stream`/`events`
   at the top level, and verification that the number of `server{}` blocks matches the number of
   active hosts.
5. **Per-host history** with diff and rollback.
6. **Upgrade preflight**: before changing the image, every vhost is validated with
   the new binary; if any of them fails, the upgrade stops and the affected ones are listed.

## Consequences

- Positive: the user can copy snippets from anywhere, knowing which version
  they are pasting them against; a broken snippet does not take down the proxy or other hosts; upgrading stops being a gamble.
- Negative: ~1 extra week of development; the editor adds ~120 KB to the panel bundle.
- Rejected: our own parser (it would lie sooner than nginx), a full visual editor (a different
  product), and accepting snippets without isolation (a classic failure of proxy panels).
