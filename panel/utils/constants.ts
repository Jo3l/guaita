// SPDX-License-Identifier: GPL-3.0-only
/** STag colour variants. Shared so that an invented value fails in the
 *  typecheck instead of rendering unstyled silently. */
export type STagVariant = "default" | "primary" | "success" | "warning" | "danger" | "info";

/** Product version. It is bumped together with panel/package.json and core/Cargo.toml. */
export const APP_VERSION = "0.1.0";
