// SPDX-License-Identifier: GPL-3.0-only
//
// Port of hyalite v0.3.0 — https://github.com/VII-Cae/hyalite--liquid-glass — MIT © 2026 VII-Cae.
// Kept: the displacement-map builder and the filter graph. Dropped: the cache, the watchers, the
// materialise ramp and the `self` mode, which the topbar does not use.
//
// The element is treated as a slab of glass with a rounded bevel along its edge. For its exact
// size and corner radii a displacement map is computed — R = x offset, G = y offset, B = rim
// light — with `filterUnits="userSpaceOnUse"`, so the offsets are real pixels and the same
// geometry gives the same refraction at any width.
//
// Three rules from the original, each one leaves a visible artifact if broken:
//   1. the displacement must not fold: the decay slope is capped at MAX_SLOPE px/px;
//   2. the bevel cannot be wider than the corner radius, or every corner grows a crease;
//   3. the direction comes from a larger rounded rect (radius + bevel), so the turn from "pull
//      down" to "pull right" is spread along a longer arc.

const N_GLASS = 1.5;
const MAX_SLOPE = 0.85;
const AA_SLOPE = 0.3;

export interface GlassOptions {
  /** Bent zone along the edge, px. Clamped to the largest corner radius. */
  bevel: number;
  /** Glass thickness, px — how far the edge pulls the backdrop inward. */
  thickness: number;
  /** Frost, px (the filter's own blur, so it survives the displacement). */
  blur: number;
  /** Chromatic aberration, 0–0.5. */
  dispersion: number;
  /** Extra blur of the rim ring that hides the browser's nearest-neighbour stairs, px. */
  smooth: number;
  /** Light direction in degrees: 0 = straight above, positive = clockwise. */
  light: number;
}

type Radii = [number, number, number, number];
type Map = { url: string; maxd: number; inner: { url: string; maxd: number }; split: number };

const SVG_NS = "http://www.w3.org/2000/svg";
const XLINK_NS = "http://www.w3.org/1999/xlink";

function prim(tag: string, attrs: Record<string, string | number>): SVGElement {
  const el = document.createElementNS(SVG_NS, tag);
  for (const key in attrs) el.setAttribute(key, String(attrs[key]));
  return el;
}

/** Signed distance to a rounded rect with per-corner radii (negative inside). */
function makeSdf(w: number, h: number, radii: Radii): (x: number, y: number) => number {
  const cx = w / 2;
  const cy = h / 2;
  return (x, y) => {
    const dx = x - cx;
    const dy = y - cy;
    const r = dx < 0 ? (dy < 0 ? radii[0] : radii[3]) : dy < 0 ? radii[1] : radii[2];
    const qx = Math.abs(dx) - (w / 2 - r);
    const qy = Math.abs(dy) - (h / 2 - r);
    const ox = Math.max(qx, 0);
    const oy = Math.max(qy, 0);
    return Math.min(Math.max(qx, qy), 0) + Math.hypot(ox, oy) - r;
  };
}

/** Snell's law through a slab of thickness t0 with a quarter-circle bevel of width/height b. */
function profile(depth: number, b: number, t0: number): { disp: number; tilt: number } {
  const u = Math.min(1, Math.max(0, 1 - depth / b));
  const s = Math.sqrt(Math.max(1e-6, 1 - u * u));
  const alpha = Math.min(Math.atan(u / s), 1.4);
  const beta = Math.asin(Math.sin(alpha) / N_GLASS);
  return { disp: (t0 + b * s) * Math.tan(alpha - beta), tilt: Math.sin(alpha) };
}

function buildMap(w: number, h: number, radii: Radii, o: GlassOptions): Map {
  const rMax = Math.max(1, ...radii);
  const bevel = Math.max(1, Math.min(o.bevel, rMax, Math.floor(Math.min(w, h) / 2) - 1));

  // Displacement table built from the inner edge outward, with the no-fold constraint.
  const step = 0.25;
  const n = Math.ceil(bevel / step);
  const tab = new Float64Array(n + 1);
  tab[n] = 0;
  for (let i = n - 1; i >= 0; i--) {
    tab[i] = Math.min(profile(i * step, bevel, o.thickness).disp, tab[i + 1] + MAX_SLOPE * step);
  }
  const maxd = Math.max(tab[0], 1e-6);
  const lerp = (t: Float64Array, d: number): number => {
    const f = Math.min(n - 1e-6, Math.max(0, d) / step);
    const i = Math.floor(f);
    const u = f - i;
    return t[i] * (1 - u) + t[i + 1] * u;
  };
  const mAt = (d: number) => lerp(tab, d);

  // Two passes of equal stretch: the outer pass moves the sample by split·m(x) first, so the
  // inner table is indexed by that depth — solved by bisection.
  let sMax = 0;
  for (let i = 0; i < n; i++) sMax = Math.max(sMax, (tab[i] - tab[i + 1]) / step);
  const split = sMax > 1e-6 ? (1 - Math.sqrt(1 - sMax)) / sMax : 0.5;
  const tab1 = new Float64Array(n + 1);
  for (let j = 0; j <= n; j++) {
    const y = j * step;
    let lo = 0;
    let hi = y <= split * maxd ? 0 : bevel;
    for (let it = 0; it < 24 && hi > lo; it++) {
      const mid = (lo + hi) / 2;
      if (mid + split * mAt(mid) < y) lo = mid;
      else hi = mid;
    }
    tab1[j] = (1 - split) * mAt(hi);
  }
  const maxd1 = Math.max(tab1[0], 1e-6);
  const m1At = (d: number) => lerp(tab1, d);
  const wAt = (d: number): number => {
    const i = Math.floor(Math.min(n - 1e-6, Math.max(0, d) / step));
    return Math.min(1, (tab1[i] - tab1[i + 1]) / step / AA_SLOPE);
  };

  const sdf = makeSdf(w, h, radii);
  const cap = Math.min(w, h) - 0.5;
  const sdfDir = makeSdf(w, h, radii.map((r) => Math.min(r + bevel, cap)) as Radii);

  const a = (o.light * Math.PI) / 180;
  const lx = Math.sin(a);
  const ly = -Math.cos(a);

  const canvas = document.createElement("canvas");
  canvas.width = Math.max(2, Math.round(w));
  canvas.height = Math.max(2, Math.round(h));
  const ctx = canvas.getContext("2d")!;
  const img = ctx.createImageData(canvas.width, canvas.height);
  const d = img.data;
  const img1 = ctx.createImageData(canvas.width, canvas.height);
  const d1 = img1.data;

  const e = 0.5;
  for (let y = 0; y < canvas.height; y++) {
    for (let x = 0; x < canvas.width; x++) {
      const px = x + 0.5;
      const py = y + 0.5;
      const depth = -sdf(px, py);
      let gx = 0;
      let gy = 0;
      let m = 0;
      let m1 = 0;
      let rw = 0;
      if (depth < bevel) {
        const dd = Math.max(0, depth);
        m = mAt(dd);
        m1 = m1At(dd);
        rw = wAt(dd);
        gx = sdfDir(px + e, py) - sdfDir(px - e, py);
        gy = sdfDir(px, py + e) - sdfDir(px, py - e);
        const gl = Math.hypot(gx, gy) || 1;
        gx /= gl;
        gy /= gl;
      }
      const i = (y * canvas.width + x) * 4;
      d[i] = Math.round(128 - (gx * m) / maxd * 127);
      d[i + 1] = Math.round(128 - (gy * m) / maxd * 127);
      d[i + 2] = 0;
      d[i + 3] = 255;
      d1[i] = Math.round(128 - (gx * m1) / maxd1 * 127);
      d1[i + 1] = Math.round(128 - (gy * m1) / maxd1 * 127);
      d1[i + 2] = Math.round(255 * rw);
      d1[i + 3] = 255;
    }
  }
  ctx.putImageData(img, 0, 0);
  const url = canvas.toDataURL("image/png");
  ctx.putImageData(img1, 0, 0);
  const url1 = canvas.toDataURL("image/png");
  return { url, maxd, inner: { url: url1, maxd: maxd1 }, split };
}

const ONLY: Record<string, string> = {
  R: "1 0 0 0 0  0 0 0 0 0  0 0 0 0 0  0 0 0 1 0",
  G: "0 0 0 0 0  0 1 0 0 0  0 0 0 0 0  0 0 0 1 0",
  B: "0 0 0 0 0  0 0 0 0 0  0 0 1 0 0  0 0 0 1 0",
};

function buildFilter(id: string, w: number, h: number, map: Map, o: GlassOptions): SVGElement {
  const f = prim("filter", {
    id,
    filterUnits: "userSpaceOnUse",
    primitiveUnits: "userSpaceOnUse",
    x: 0,
    y: 0,
    width: w,
    height: h,
    "color-interpolation-filters": "sRGB",
  });
  const image = (url: string, result: string): SVGElement => {
    const el = prim("feImage", { x: 0, y: 0, width: w, height: h, preserveAspectRatio: "none", result });
    el.setAttribute("href", url);
    el.setAttributeNS(XLINK_NS, "xlink:href", url);
    return el;
  };
  f.appendChild(image(map.url, "map"));
  f.appendChild(prim("feGaussianBlur", { in: "SourceGraphic", stdDeviation: o.blur, result: "soft" }));

  const scale = 2 * map.maxd;
  let src = "soft";
  let outer = scale;
  let disp = o.dispersion;
  if (o.smooth > 0) {
    // The browser samples the bent picture nearest-neighbour, so the field is split into two
    // passes of equal stretch and the ring that carries the first one is blurred.
    f.appendChild(image(map.inner.url, "inner"));
    f.appendChild(
      prim("feDisplacementMap", {
        in: "soft",
        in2: "inner",
        scale: (2 * map.inner.maxd).toFixed(2),
        xChannelSelector: "R",
        yChannelSelector: "G",
        result: "bent",
      }),
    );
    f.appendChild(prim("feGaussianBlur", { in: "bent", stdDeviation: o.smooth, result: "bentSoft" }));
    f.appendChild(
      prim("feColorMatrix", {
        in: "inner",
        type: "matrix",
        values: "0 0 0 0 0  0 0 0 0 0  0 0 0 0 0  0 0 1 0 0",
        result: "ring",
      }),
    );
    const inv = prim("feComponentTransfer", { in: "ring", result: "ringInv" });
    inv.appendChild(prim("feFuncA", { type: "table", tableValues: "1 0" }));
    f.appendChild(inv);
    f.appendChild(prim("feComposite", { in: "bentSoft", in2: "ring", operator: "in", result: "ringIn" }));
    f.appendChild(prim("feComposite", { in: "bent", in2: "ringInv", operator: "in", result: "ringOut" }));
    f.appendChild(
      prim("feComposite", {
        in: "ringIn",
        in2: "ringOut",
        operator: "arithmetic",
        k1: 0,
        k2: 1,
        k3: 1,
        k4: 0,
        result: "mid",
      }),
    );
    src = "mid";
    outer = scale * map.split;
    disp = Math.min(0.95, o.dispersion / map.split);
  }

  if (disp > 0) {
    const scales: Record<string, number> = { R: outer * (1 - disp), G: outer, B: outer * (1 + disp) };
    for (const ch of ["R", "G", "B"]) {
      f.appendChild(
        prim("feDisplacementMap", {
          in: src,
          in2: "map",
          scale: scales[ch].toFixed(2),
          xChannelSelector: "R",
          yChannelSelector: "G",
          result: "d" + ch,
        }),
      );
      f.appendChild(prim("feColorMatrix", { in: "d" + ch, type: "matrix", values: ONLY[ch], result: "c" + ch }));
    }
    f.appendChild(
      prim("feComposite", { in: "cR", in2: "cG", operator: "arithmetic", k1: 0, k2: 1, k3: 1, k4: 0, result: "cRG" }),
    );
    f.appendChild(
      prim("feComposite", { in: "cRG", in2: "cB", operator: "arithmetic", k1: 0, k2: 1, k3: 1, k4: 0, result: "glass" }),
    );
  } else {
    f.appendChild(
      prim("feDisplacementMap", {
        in: src,
        in2: "map",
        scale: outer.toFixed(2),
        xChannelSelector: "R",
        yChannelSelector: "G",
        result: "glass",
      }),
    );
  }
  return f;
}

/** Corner radii in px, following CSS's shared shrink factor. */
function radiiOf(el: HTMLElement, w: number, h: number): Radii {
  const cs = getComputedStyle(el);
  const one = (value: string): number => {
    const t = String(value).trim().split(/\s+/)[0] || "0";
    const n = parseFloat(t);
    if (!Number.isFinite(n)) return 0;
    return Math.max(0, t.endsWith("%") ? (n / 100) * Math.min(w, h) : n);
  };
  const radii = [
    cs.borderTopLeftRadius,
    cs.borderTopRightRadius,
    cs.borderBottomRightRadius,
    cs.borderBottomLeftRadius,
  ].map(one) as Radii;
  let factor = 1;
  for (const [len, sum] of [
    [w, radii[0] + radii[1]],
    [h, radii[1] + radii[2]],
    [w, radii[2] + radii[3]],
    [h, radii[3] + radii[0]],
  ]) {
    if (sum > len) factor = Math.min(factor, len / sum);
  }
  return (factor < 1 ? radii.map((v) => v * factor) : radii) as Radii;
}

let seq = 0;

/**
 * Only Chromium runs SVG backdrop filters: Firefox reports support but paints the element
 * unfiltered and Safari keeps just the blur, so the UA is checked too.
 */
function supported(): boolean {
  try {
    const css =
      CSS.supports("backdrop-filter", "url(#x)") || CSS.supports("-webkit-backdrop-filter", "url(#x)");
    const uad = (navigator as Navigator & { userAgentData?: { brands?: { brand: string }[] } }).userAgentData;
    const chromium = uad?.brands
      ? uad.brands.some((b) => /Chromium/i.test(b.brand))
      : /Chrome\/\d+/.test(navigator.userAgent);
    return css && chromium;
  } catch {
    return false;
  }
}

/**
 * Build the refraction for `el` and point `--guaita-glass` at it. Where the engine cannot run it
 * the variable is left unset, so the CSS fallback (`blur(...)`) stays in place. The caller owns
 * the ResizeObserver, because the map depends on the element's size.
 */
export function buildGlass(el: HTMLElement, host: SVGSVGElement, opts: GlassOptions): void {
  if (!supported()) {
    el.style.removeProperty("--guaita-glass");
    return;
  }
  const w = Math.round(el.offsetWidth);
  const h = Math.round(el.offsetHeight);
  if (w < 4 || h < 4) return;
  const radii = radiiOf(el, w, h);
  const map = buildMap(w, h, radii, opts);
  const id = "guaita-glass-" + ++seq;
  const filter = buildFilter(id, w, h, map, opts);
  host.replaceChildren(filter);
  el.style.setProperty("--guaita-glass", `url(#${id})`);
}
