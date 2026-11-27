// SPDX-License-Identifier: GPL-3.0-only
/** Variantes de color de STag. Compartido para que un valor inventado falle en el
 *  typecheck en vez de renderizar sin estilo en silencio. */
export type STagVariant = "default" | "primary" | "success" | "warning" | "danger" | "info";

/** Versión del producto. Se sube junto con panel/package.json y core/Cargo.toml. */
export const APP_VERSION = "0.1.0";
