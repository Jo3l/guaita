/* ==========================================================================
   Guaita — the header's glass.

   Port of hyalite v0.3.0 — https://github.com/VII-Cae/hyalite--liquid-glass —
   MIT © 2026 VII-Cae. Kept: the displacement-map builder and the filter graph.
   Dropped: the cache, the watchers, the materialise ramp and the `self` mode,
   which a header does not use. This is the same engine the panel's topbar runs
   (panel/utils/hyalite.ts), so both refractions are built the same way.

   The bar is treated as a slab of glass with a bevel along its edges: a band of
   the bar's own pixels where the picture is bent inward. For its exact size and
   corner radii a displacement map is computed — R = x offset, G = y offset —
   with `filterUnits="userSpaceOnUse"`, so the offsets are real pixels and the
   same geometry bends the same way at any width. The CSS points
   `--guaita-glass` at the filter; without it the stylesheet's own `blur()` stays
   in place, which is a smear and not a bend.

   Rules this script keeps:
   - nothing is built unless the browser really runs an SVG backdrop filter:
     Firefox reports support and paints the bar unfiltered, Safari keeps the
     blur, so the engine is checked and the UA with it;
   - the map is rebuilt only when the bar's box changes (ResizeObserver,
     debounced), because it is computed per pixel size;
   - it touches nothing outside the header: no globals, no ids it does not own.
   ========================================================================== */

(function () {
  "use strict";

  var bar = document.querySelector(".site-header");
  if (!bar || !document.createElementNS) return;

  var N_GLASS = 1.5;
  var MAX_SLOPE = 0.85;
  var AA_SLOPE = 0.3;

  /* The panel's topbar recipe, same frost included: bevel in px (the width of the
     band that bends), glass thickness, chromatic aberration and the light from
     the lower right. The tint lives in the stylesheet. */
  var OPTIONS = { bevel: 24, thickness: 48, blur: 3, dispersion: 0.28, smooth: 0, light: -145 };

  var SVG_NS = "http://www.w3.org/2000/svg";
  var XLINK_NS = "http://www.w3.org/1999/xlink";

  function prim(tag, attrs) {
    var el = document.createElementNS(SVG_NS, tag);
    for (var key in attrs) el.setAttribute(key, String(attrs[key]));
    return el;
  }

  /* ---- 1. The displacement map ---------------------------------------- */

  /* Signed distance to a rounded rect with per-corner radii (negative inside). */
  function makeSdf(w, h, radii) {
    var cx = w / 2;
    var cy = h / 2;
    return function (x, y) {
      var dx = x - cx;
      var dy = y - cy;
      var r = dx < 0 ? (dy < 0 ? radii[0] : radii[3]) : dy < 0 ? radii[1] : radii[2];
      var qx = Math.abs(dx) - (w / 2 - r);
      var qy = Math.abs(dy) - (h / 2 - r);
      var ox = Math.max(qx, 0);
      var oy = Math.max(qy, 0);
      return Math.min(Math.max(qx, qy), 0) + Math.hypot(ox, oy) - r;
    };
  }

  /* Snell's law through a slab of thickness t0 with a quarter-circle bevel b. */
  function profile(depth, b, t0) {
    var u = Math.min(1, Math.max(0, 1 - depth / b));
    var s = Math.sqrt(Math.max(1e-6, 1 - u * u));
    var alpha = Math.min(Math.atan(u / s), 1.4);
    var beta = Math.asin(Math.sin(alpha) / N_GLASS);
    return { disp: (t0 + b * s) * Math.tan(alpha - beta), tilt: Math.sin(alpha) };
  }

  function buildMap(w, h, radii, o) {
    /* hyalite clamps the bevel to the corner radius, so a rounded pane never creases at its
       corners. This bar is square, where that clamp leaves a 1 px band and no refraction at all,
       so the band is bounded by the bar's own height instead: the corner still turns smoothly
       because the direction field comes from the same rect grown by the bevel (see sdfDir). */
    var bevel = Math.max(1, Math.min(o.bevel, Math.floor(Math.min(w, h) / 2) - 1));

    /* Displacement table built from the inner edge outward, with the no-fold
       constraint: the decay slope may not exceed MAX_SLOPE px/px. */
    var step = 0.25;
    var n = Math.ceil(bevel / step);
    var tab = new Float64Array(n + 1);
    var i;
    tab[n] = 0;
    for (i = n - 1; i >= 0; i--) {
      tab[i] = Math.min(profile(i * step, bevel, o.thickness).disp, tab[i + 1] + MAX_SLOPE * step);
    }
    var maxd = Math.max(tab[0], 1e-6);
    function lerp(t, d) {
      var f = Math.min(n - 1e-6, Math.max(0, d) / step);
      var j = Math.floor(f);
      var u = f - j;
      return t[j] * (1 - u) + t[j + 1] * u;
    }
    function mAt(d) {
      return lerp(tab, d);
    }

    /* Two passes of equal stretch: the outer pass moves the sample by
       split·m(x) first, so the inner table is indexed by that depth — solved by
       bisection. */
    var sMax = 0;
    for (i = 0; i < n; i++) sMax = Math.max(sMax, (tab[i] - tab[i + 1]) / step);
    var split = sMax > 1e-6 ? (1 - Math.sqrt(1 - sMax)) / sMax : 0.5;
    var tab1 = new Float64Array(n + 1);
    for (var j = 0; j <= n; j++) {
      var y = j * step;
      var lo = 0;
      var hi = y <= split * maxd ? 0 : bevel;
      for (var it = 0; it < 24 && hi > lo; it++) {
        var mid = (lo + hi) / 2;
        if (mid + split * mAt(mid) < y) lo = mid;
        else hi = mid;
      }
      tab1[j] = (1 - split) * mAt(hi);
    }
    var maxd1 = Math.max(tab1[0], 1e-6);
    function m1At(d) {
      return lerp(tab1, d);
    }
    function wAt(d) {
      var k = Math.floor(Math.min(n - 1e-6, Math.max(0, d) / step));
      return Math.min(1, (tab1[k] - tab1[k + 1]) / step / AA_SLOPE);
    }

    var sdf = makeSdf(w, h, radii);
    var cap = Math.min(w, h) - 0.5;
    var sdfDir = makeSdf(
      w,
      h,
      radii.map(function (r) {
        return Math.min(r + bevel, cap);
      })
    );

    var a = (o.light * Math.PI) / 180;
    var lx = Math.sin(a);
    var ly = -Math.cos(a);

    var canvas = document.createElement("canvas");
    canvas.width = Math.max(2, Math.round(w));
    canvas.height = Math.max(2, Math.round(h));
    var ctx = canvas.getContext("2d");
    var img = ctx.createImageData(canvas.width, canvas.height);
    var d = img.data;
    var img1 = ctx.createImageData(canvas.width, canvas.height);
    var d1 = img1.data;

    var e = 0.5;
    for (var py = 0; py < canvas.height; py++) {
      for (var px = 0; px < canvas.width; px++) {
        var sx = px + 0.5;
        var sy = py + 0.5;
        var depth = -sdf(sx, sy);
        var gx = 0;
        var gy = 0;
        var m = 0;
        var m1 = 0;
        var rw = 0;
        if (depth < bevel) {
          var dd = Math.max(0, depth);
          m = mAt(dd);
          m1 = m1At(dd);
          rw = wAt(dd);
          gx = sdfDir(sx + e, sy) - sdfDir(sx - e, sy);
          gy = sdfDir(sx, sy + e) - sdfDir(sx, sy - e);
          var gl = Math.hypot(gx, gy) || 1;
          gx /= gl;
          gy /= gl;
          /* The bar is attached to the top of the viewport, so there is no backdrop above its
             top edge: bending there can only stretch the tint into a bright band. The bend fades
             in over the first bevel px; the bottom edge, where the page really flows in, keeps
             its full strength. */
          var fade = Math.min(1, Math.max(0, sy / bevel));
          fade = fade * fade * (3 - 2 * fade);
          m *= fade;
          m1 *= fade;
          rw *= fade;
        }
        var k = (py * canvas.width + px) * 4;
        d[k] = Math.round(128 - ((gx * m) / maxd) * 127);
        d[k + 1] = Math.round(128 - ((gy * m) / maxd) * 127);
        d[k + 2] = 0;
        d[k + 3] = 255;
        d1[k] = Math.round(128 - ((gx * m1) / maxd1) * 127);
        d1[k + 1] = Math.round(128 - ((gy * m1) / maxd1) * 127);
        d1[k + 2] = Math.round(255 * rw);
        d1[k + 3] = 255;
      }
    }
    ctx.putImageData(img, 0, 0);
    var url = canvas.toDataURL("image/png");
    ctx.putImageData(img1, 0, 0);
    var url1 = canvas.toDataURL("image/png");
    return { url: url, maxd: maxd, inner: { url: url1, maxd: maxd1 }, split: split };
  }

  /* ---- 2. The filter graph -------------------------------------------- */

  var ONLY = {
    R: "1 0 0 0 0  0 0 0 0 0  0 0 0 0 0  0 0 0 1 0",
    G: "0 0 0 0 0  0 1 0 0 0  0 0 0 0 0  0 0 0 1 0",
    B: "0 0 0 0 0  0 0 0 0 0  0 0 1 0 0  0 0 0 1 0"
  };

  function buildFilter(id, w, h, map, o) {
    var f = prim("filter", {
      id: id,
      filterUnits: "userSpaceOnUse",
      primitiveUnits: "userSpaceOnUse",
      x: 0,
      y: 0,
      width: w,
      height: h,
      "color-interpolation-filters": "sRGB"
    });
    function image(url, result) {
      var el = prim("feImage", {
        x: 0,
        y: 0,
        width: w,
        height: h,
        preserveAspectRatio: "none",
        result: result
      });
      el.setAttribute("href", url);
      el.setAttributeNS(XLINK_NS, "xlink:href", url);
      return el;
    }
    f.appendChild(image(map.url, "map"));
    /* The frost lives inside the filter, before the displacement: Chromium
       drops a `blur()` written in the CSS chain, and an feGaussianBlur placed
       after the feDisplacementMap. */
    f.appendChild(prim("feGaussianBlur", { in: "SourceGraphic", stdDeviation: o.blur, result: "soft" }));

    var scale = 2 * map.maxd;
    var src = "soft";
    var outer = scale;
    var disp = o.dispersion;
    if (o.smooth > 0) {
      /* The browser samples the bent picture nearest-neighbour, so the field is
         split into two passes of equal stretch and the ring carrying the first
         one is blurred. */
      f.appendChild(image(map.inner.url, "inner"));
      f.appendChild(
        prim("feDisplacementMap", {
          in: "soft",
          in2: "inner",
          scale: (2 * map.inner.maxd).toFixed(2),
          xChannelSelector: "R",
          yChannelSelector: "G",
          result: "bent"
        })
      );
      f.appendChild(prim("feGaussianBlur", { in: "bent", stdDeviation: o.smooth, result: "bentSoft" }));
      f.appendChild(
        prim("feColorMatrix", {
          in: "inner",
          type: "matrix",
          values: "0 0 0 0 0  0 0 0 0 0  0 0 0 0 0  0 0 1 0 0",
          result: "ring"
        })
      );
      var inv = prim("feComponentTransfer", { in: "ring", result: "ringInv" });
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
          result: "mid"
        })
      );
      src = "mid";
      outer = scale * map.split;
      disp = Math.min(0.95, o.dispersion / map.split);
    }

    if (disp > 0) {
      var scales = { R: outer * (1 - disp), G: outer, B: outer * (1 + disp) };
      ["R", "G", "B"].forEach(function (ch) {
        f.appendChild(
          prim("feDisplacementMap", {
            in: src,
            in2: "map",
            scale: scales[ch].toFixed(2),
            xChannelSelector: "R",
            yChannelSelector: "G",
            result: "d" + ch
          })
        );
        f.appendChild(prim("feColorMatrix", { in: "d" + ch, type: "matrix", values: ONLY[ch], result: "c" + ch }));
      });
      f.appendChild(
        prim("feComposite", { in: "cR", in2: "cG", operator: "arithmetic", k1: 0, k2: 1, k3: 1, k4: 0, result: "cRG" })
      );
      f.appendChild(
        prim("feComposite", { in: "cRG", in2: "cB", operator: "arithmetic", k1: 0, k2: 1, k3: 1, k4: 0, result: "glass" })
      );
    } else {
      f.appendChild(
        prim("feDisplacementMap", {
          in: src,
          in2: "map",
          scale: outer.toFixed(2),
          xChannelSelector: "R",
          yChannelSelector: "G",
          result: "glass"
        })
      );
    }
    return f;
  }

  /* ---- 3. Mount -------------------------------------------------------- */

  /* Corner radii in px, following CSS's shared shrink factor. */
  function radiiOf(el, w, h) {
    var cs = getComputedStyle(el);
    function one(value) {
      var t = String(value).trim().split(/\s+/)[0] || "0";
      var n = parseFloat(t);
      if (!isFinite(n)) return 0;
      return Math.max(0, t.charAt(t.length - 1) === "%" ? (n / 100) * Math.min(w, h) : n);
    }
    var radii = [
      cs.borderTopLeftRadius,
      cs.borderTopRightRadius,
      cs.borderBottomRightRadius,
      cs.borderBottomLeftRadius
    ].map(one);
    var factor = 1;
    [[w, radii[0] + radii[1]], [h, radii[1] + radii[2]], [w, radii[2] + radii[3]], [h, radii[3] + radii[0]]].forEach(
      function (pair) {
        if (pair[1] > pair[0]) factor = Math.min(factor, pair[0] / pair[1]);
      }
    );
    return factor < 1
      ? radii.map(function (v) {
          return v * factor;
        })
      : radii;
  }

  /* Only Chromium runs SVG backdrop filters: Firefox reports support but paints
     the element unfiltered and Safari keeps just the blur, so the UA is checked
     too. */
  function supported() {
    try {
      var css = CSS.supports("backdrop-filter", "url(#x)") || CSS.supports("-webkit-backdrop-filter", "url(#x)");
      var uad = navigator.userAgentData;
      var chromium = uad && uad.brands ? uad.brands.some(function (b) {
        return /Chromium/i.test(b.brand);
      }) : /Chrome\/\d+/.test(navigator.userAgent);
      return !!css && !!chromium;
    } catch (err) {
      return false;
    }
  }

  var host = document.createElementNS(SVG_NS, "svg");
  host.setAttribute("class", "glass-defs");
  host.setAttribute("width", "0");
  host.setAttribute("height", "0");
  host.setAttribute("aria-hidden", "true");
  host.setAttribute("focusable", "false");
  /* Outside the bar, like the panel's layout: a filter that lived inside the element it filters
     would be asking the browser to paint the pane from inside itself. */
  document.body.appendChild(host);

  var seq = 0;

  function build() {
    if (!supported()) {
      bar.style.removeProperty("--guaita-glass");
      return;
    }
    var w = Math.round(bar.offsetWidth);
    var h = Math.round(bar.offsetHeight);
    if (w < 4 || h < 4) return;
    var map = buildMap(w, h, radiiOf(bar, w, h), OPTIONS);
    var id = "guaita-glass-" + ++seq;
    host.replaceChildren(buildFilter(id, w, h, map, OPTIONS));
    bar.style.setProperty("--guaita-glass", "url(#" + id + ")");
  }

  build();

  var timer;
  new ResizeObserver(function () {
    clearTimeout(timer);
    timer = setTimeout(build, 120);
  }).observe(bar);
})();
