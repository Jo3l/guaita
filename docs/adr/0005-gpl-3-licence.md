# ADR 0005 — GPL-3.0-only licence for the whole product

- **Status:** accepted
- **Date:** 2026-11-25
- **Partly supersedes:** ADR 0002 (which set MIT)
- **Related:** ADR 0004 (stack)

## Context

ADR 0002 set **MIT** because the two sources of reuse (wirust and TransMule) are
GPL-3.0, and "writing from scratch" forced the UI to be rewritten. With the project already under way:

- The panel is the same code as TransMule's, of which we are the authors: keeping two licences
  only forces rewriting 17 components (~950 LOC) and watching by hand that they do not diverge.
- Guaita is distributed as a Docker image/binary for RouterOS and systemd. It is not embedded in
  third-party proprietary products nor offered as a library.
- The preference for MIT was a generic precaution, not a business requirement.

## Decision

1. The whole repository (`core/` and `panel/`) is **GPL-3.0-only**; the full text is in
   `LICENSE`.
2. Code from TransMule may be **ported** as is (`S*` components, themes, composables) and from
   third parties compatible with GPLv3 (`wirust` GPL-3.0-only, `acme.sh` GPL-3.0).
3. Still prohibited: **AGPL-3.0** (`nginx-ui`, `pangolin`) and **GPL-2.0-only** (`fail2ban`), due to
   licence incompatibility.
4. The core remains our own: wirust's engine is not adapted by **design**, not by licence.

## Consequences

- **Positive:** the UI rewrite disappears (~1 week and the risk of visual divergence);
  a fix in an `S*` serves both products; loose pieces from GPL-3.0 projects can be taken if it
  ever suits.
- **Negative:** guaita cannot be distributed inside proprietary software; every binary
  delivered requires offering the corresponding source; `LICENSE` and SPDX headers have to be
  maintained in new files.
- **Mitigation:** the image publishes the exact commit tag it was built from; ported
  files keep their copyright header.
- **Ownership:** the copyright is ours, so a future relicensing (e.g. commercial dual
  licensing) remains possible as long as no external contributions without a CLA come in.

## Alternatives considered

- **MIT + rewriting the UI:** ~1 week of work and permanent divergence in exchange for a
  commercial freedom that is not used today.
- **Dual licence (core MIT, panel GPL):** the product is distributed as a single artefact;
  splitting licences complicates distribution and brings nothing, because the core is not used separately.
- **GPL fork of wirust:** the licence no longer prevents it, but its engine is built around
  `CONNECT` and has no vhost table (§3 of the report).
