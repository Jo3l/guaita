// SPDX-License-Identifier: GPL-3.0-only
/** STag colour variants. Shared so that an invented value fails in the
 *  typecheck instead of rendering unstyled silently. */
export type STagVariant = "default" | "primary" | "success" | "warning" | "danger" | "info";

/** Product version. It is bumped together with panel/package.json and core/Cargo.toml. */
export const APP_VERSION = "0.1.5";

/**
 * Where the About intro's media lives. The font sheet, the orb, the CRT overlay and the music are
 * ~2.2 MB and the installation has to fit on a router, so they are **not** in the image: they stay
 * in the repository (`about-assets/`) and are fetched at runtime from jsDelivr, which is a CDN for
 * this same repository. The first URL is pinned to the release tag, so a build and its media always
 * match; the second is the branch, for a build that runs ahead of its tag (development, or the
 * window between a version bump and the tag). If neither answers the About tab keeps running
 * without them — the rest of the panel never depends on it.
 */
const ABOUT_MEDIA_REPO = "https://cdn.jsdelivr.net/gh/Jo3l/guaita";
export const ABOUT_MEDIA_BASE = `${ABOUT_MEDIA_REPO}@v${APP_VERSION}/about-assets/`;
export const ABOUT_MEDIA_FALLBACK = `${ABOUT_MEDIA_REPO}@main/about-assets/`;
