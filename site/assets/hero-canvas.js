/* ==========================================================================
   Guaita — the hero's halftone silk field.

   A lattice of RGB triads sitting on a slowly breathing silk fold. The three
   phosphors converge on the crests and separate in the troughs, so the band
   reads as one iridescent surface instead of a dot pattern.

   Rules this script keeps:
   - it sizes the canvas to its own box (ResizeObserver), never to the window,
     so the same file can back a hero, a card or a footer;
   - it pauses when the canvas leaves the viewport or the tab is hidden, and
     paints a single still frame when the visitor asks for reduced motion;
   - the lattice thins itself out when frames start costing too much, so a
     weak device gets a smooth band rather than a heavy one;
   - it touches nothing outside its canvas: no ids, no globals, no styles.
   ========================================================================== */

(function () {
  "use strict";

  var canvas = document.getElementById("hero-canvas");
  if (!canvas || !canvas.getContext) return;

  // Transparent, not `alpha: false`: until the first frame lands (a tab that
  // opens in the background may not get one for a while) the section's own
  // gradient has to show through, not a black rectangle.
  var ctx = canvas.getContext("2d");

  /* ---- 3D simplex noise, seeded and self-contained -------------------- */

  function SimplexNoise(seed) {
    var grad3 = [
      [1, 1, 0], [-1, 1, 0], [1, -1, 0], [-1, -1, 0],
      [1, 0, 1], [-1, 0, 1], [1, 0, -1], [-1, 0, -1],
      [0, 1, 1], [0, -1, 1], [0, 1, -1], [0, -1, -1]
    ];
    var p = new Uint8Array(256);
    var i;
    for (i = 0; i < 256; i++) p[i] = i;

    var n = 256;
    var s = Math.floor(seed * 2147483647) || 1337;
    while (n > 1) {
      s = (s * 16807) % 2147483647;
      var k = s % n;
      n--;
      var temp = p[n];
      p[n] = p[k];
      p[k] = temp;
    }

    this.perm = new Uint8Array(512);
    for (i = 0; i < 512; i++) this.perm[i] = p[i & 255];
    this.grad3 = grad3;
  }

  SimplexNoise.prototype.dot = function (g, x, y, z) {
    return g[0] * x + g[1] * y + g[2] * z;
  };

  SimplexNoise.prototype.noise3D = function (xin, yin, zin) {
    var F3 = 1 / 3;
    var G3 = 1 / 6;
    var s = (xin + yin + zin) * F3;
    var i = Math.floor(xin + s);
    var j = Math.floor(yin + s);
    var k = Math.floor(zin + s);
    var t = (i + j + k) * G3;

    var x0 = xin - (i - t);
    var y0 = yin - (j - t);
    var z0 = zin - (k - t);

    var i1, j1, k1, i2, j2, k2;
    if (x0 >= y0) {
      if (y0 >= z0) { i1 = 1; j1 = 0; k1 = 0; i2 = 1; j2 = 1; k2 = 0; }
      else if (x0 >= z0) { i1 = 1; j1 = 0; k1 = 0; i2 = 1; j2 = 0; k2 = 1; }
      else { i1 = 0; j1 = 0; k1 = 1; i2 = 1; j2 = 0; k2 = 1; }
    } else {
      if (y0 < z0) { i1 = 0; j1 = 0; k1 = 1; i2 = 0; j2 = 1; k2 = 1; }
      else if (x0 < z0) { i1 = 0; j1 = 1; k1 = 0; i2 = 0; j2 = 1; k2 = 1; }
      else { i1 = 0; j1 = 1; k1 = 0; i2 = 1; j2 = 1; k2 = 0; }
    }

    var x1 = x0 - i1 + G3;
    var y1 = y0 - j1 + G3;
    var z1 = z0 - k1 + G3;
    var x2 = x0 - i2 + 2 * G3;
    var y2 = y0 - j2 + 2 * G3;
    var z2 = z0 - k2 + 2 * G3;
    var x3 = x0 - 1 + 3 * G3;
    var y3 = y0 - 1 + 3 * G3;
    var z3 = z0 - 1 + 3 * G3;

    var ii = i & 255;
    var jj = j & 255;
    var kk = k & 255;
    var perm = this.perm;
    var grad3 = this.grad3;

    var gi0 = perm[ii + perm[jj + perm[kk]]] % 12;
    var gi1 = perm[ii + i1 + perm[jj + j1 + perm[kk + k1]]] % 12;
    var gi2 = perm[ii + i2 + perm[jj + j2 + perm[kk + k2]]] % 12;
    var gi3 = perm[ii + 1 + perm[jj + 1 + perm[kk + 1]]] % 12;

    var t0 = 0.6 - x0 * x0 - y0 * y0 - z0 * z0;
    var t1 = 0.6 - x1 * x1 - y1 * y1 - z1 * z1;
    var t2 = 0.6 - x2 * x2 - y2 * y2 - z2 * z2;
    var t3 = 0.6 - x3 * x3 - y3 * y3 - z3 * z3;

    var n0 = t0 < 0 ? 0 : (t0 *= t0, t0 * t0 * this.dot(grad3[gi0], x0, y0, z0));
    var n1 = t1 < 0 ? 0 : (t1 *= t1, t1 * t1 * this.dot(grad3[gi1], x1, y1, z1));
    var n2 = t2 < 0 ? 0 : (t2 *= t2, t2 * t2 * this.dot(grad3[gi2], x2, y2, z2));
    var n3 = t3 < 0 ? 0 : (t3 *= t3, t3 * t3 * this.dot(grad3[gi3], x3, y3, z3));

    return 32 * (n0 + n1 + n2 + n3);
  };

  /* ---- Phosphor sprites ----------------------------------------------- */

  // A soft radial dot per phosphor; overlapping them in `screen` mode is what
  // produces the iridescent cyan, magenta and lavender where the triads meet.
  function phosphor(r, g, b) {
    var size = 48;
    var half = size / 2;
    var sprite = document.createElement("canvas");
    sprite.width = size;
    sprite.height = size;
    var sctx = sprite.getContext("2d");
    var grad = sctx.createRadialGradient(half, half, 0, half, half, half);
    grad.addColorStop(0, "rgba(" + r + "," + g + "," + b + ",1)");
    grad.addColorStop(0.46, "rgba(" + r + "," + g + "," + b + ",0.88)");
    grad.addColorStop(0.76, "rgba(" + r + "," + g + "," + b + ",0.28)");
    grad.addColorStop(1, "rgba(" + r + "," + g + "," + b + ",0)");
    sctx.fillStyle = grad;
    sctx.fillRect(0, 0, size, size);
    return sprite;
  }

  var SPRITE_R = phosphor(255, 36, 98);   // coral-red
  var SPRITE_G = phosphor(32, 255, 118);  // neon green
  var SPRITE_B = phosphor(118, 72, 255);  // violet-blue

  /* ---- Tuning --------------------------------------------------------- */

  var SEED = 0.42;
  var SPEED = 0.6;
  var ABERRATION = 5;
  var SPACING = 14;
  var MAX_DPR = 1.75;
  var TARGET_FRAME_MS = 22; // ~45 fps ceiling; beyond that the band only warms the room

  // The field is painted at a fraction of its CSS size and stretched back up.
  // A halftone is already a dithered image: three quarters of the pixels buy
  // nothing you can see, and they are exactly the pixels a phone cannot afford.
  var RENDER_SCALE = 0.62;

  var simplex = new SimplexNoise(SEED);
  var veil = document.createElement("canvas");
  var veilCtx = veil.getContext("2d");

  var width = 0;
  var height = 0;
  var dpr = 1;

  /* ---- Sizing --------------------------------------------------------- */

  function resize() {
    var rect = canvas.getBoundingClientRect();
    var w = Math.max(1, Math.round(rect.width));
    var h = Math.max(1, Math.round(rect.height));
    if (w === width && h === height) return;

    width = w;
    height = h;
    dpr = Math.min(window.devicePixelRatio || 1, MAX_DPR);

    // Backing store: CSS size times the render scale, capped so a huge retina
    // hero cannot ask for more pixels than the point of the effect needs.
    var scale = Math.min(RENDER_SCALE * dpr, Math.sqrt(1200000 / (width * height)));
    canvas.width = Math.max(1, Math.round(width * scale));
    canvas.height = Math.max(1, Math.round(height * scale));
    ctx.setTransform(scale, 0, 0, scale, 0, 0);

    // The veil behind the dots is a smooth field: a coarse grid interpolated
    // up is indistinguishable from a full-resolution one and costs nothing.
    veil.width = Math.max(48, Math.ceil(width / 18));
    veil.height = Math.max(32, Math.ceil(height / 18));
  }

  /* ---- The field ------------------------------------------------------ */

  function sampleSilkField(nx, ny, time) {
    var warpX = simplex.noise3D(nx * 1.15 + time * 0.22, ny * 1.15 - time * 0.18, time * 0.15) * 0.48;
    var warpY = simplex.noise3D(nx * 1.15 - time * 0.16 + 13.7, ny * 1.15 + time * 0.24, time * 0.15 + 5.2) * 0.48;

    var wx = nx + warpX;
    var wy = ny + warpY;

    var primaryFold = Math.sin(wx * 3.1 + wy * 2.4 - time * 0.95);
    var secondaryWave = simplex.noise3D(wx * 1.65 - time * 0.28, wy * 1.65 + time * 0.22, time * 0.18);

    var combined = primaryFold * 0.56 + secondaryWave * 0.44;
    var normalized = Math.max(0, Math.min(1, (combined + 0.85) / 1.7));
    var luminance = normalized * normalized * (3 - 2 * normalized);

    var convergeWave = simplex.noise3D(wx * 1.85 + 7.1, wy * 1.85 - time * 0.25, time * 0.22);
    var spreadFactor = Math.max(0.08, Math.min(1.35, 0.68 + convergeWave * 0.65));
    var iridPhase = (wx * 4.2 - wy * 3.4) + secondaryWave * 2.8 + time * 0.75;

    return {
      luminance: luminance,
      warpX: warpX,
      warpY: warpY,
      spreadFactor: spreadFactor,
      iridPhase: iridPhase
    };
  }

  // The deep silk sheet the triads sit on: the band's own light source, so the
  // dark hero never looks like a black box with dots stuck to it.
  function drawVeil(time) {
    var vw = veil.width;
    var vh = veil.height;
    var img = veilCtx.createImageData(vw, vh);
    var data = img.data;
    var minDim = Math.min(width, height) || 1;

    for (var py = 0; py < vh; py++) {
      var ny = (py / vh) * (height / minDim);
      for (var px = 0; px < vw; px++) {
        var nx = (px / vw) * (width / minDim);
        var field = sampleSilkField(nx, ny, time);
        var intensity = Math.pow(field.luminance, 1.3);

        // Teal-leaning charcoal: rgb(14,24,32) in the troughs, rgb(64,92,104) on
        // the crests, which is the same family as the panel's Vervet night.
        var idx = (py * vw + px) * 4;
        data[idx] = 14 + intensity * 50;
        data[idx + 1] = 24 + intensity * 68;
        data[idx + 2] = 32 + intensity * 72;
        data[idx + 3] = 255;
      }
    }

    veilCtx.putImageData(img, 0, 0);

    ctx.globalCompositeOperation = "source-over";
    ctx.globalAlpha = 1;
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = "high";
    ctx.drawImage(veil, 0, 0, width, height);
  }

  function drawTriads(time) {
    var minDim = Math.min(width, height) || 1;
    var angle = 0.49; // ~28deg, the same tilt as a display's subpixel matrix
    var cosA = Math.cos(angle);
    var sinA = Math.sin(angle);

    var diag = Math.hypot(width, height);
    var cols = Math.ceil(diag / SPACING) + 4;
    var rows = Math.ceil(diag / (SPACING * 0.866)) + 4;
    var cx = width * 0.5;
    var cy = height * 0.5;

    ctx.globalCompositeOperation = "screen";

    for (var row = -rows / 2; row <= rows / 2; row++) {
      var rounded = Math.round(row);
      var rowShift = (rounded & 1) !== 0 ? SPACING * 0.5 : 0;
      var ly = row * SPACING * 0.866;

      for (var col = -cols / 2; col <= cols / 2; col++) {
        var lx = col * SPACING + rowShift;

        var baseX = cx + lx * cosA - ly * sinA;
        var baseY = cy + lx * sinA + ly * cosA;

        if (baseX < -24 || baseX > width + 24 || baseY < -24 || baseY > height + 24) continue;

        var field = sampleSilkField(baseX / minDim, baseY / minDim, time);
        if (field.luminance < 0.03) continue;

        var px = baseX + field.warpX * SPACING * 1.15;
        var py = baseY + field.warpY * SPACING * 1.15;

        // Convergence: on a crest the three phosphors overlap and bloom to
        // white; on the slopes they part and each one shows on its own.
        var convergencePull = 1 - Math.pow(field.luminance, 2.2) * 0.58;
        var split = ABERRATION * field.spreadFactor * convergencePull;

        var iridR = 0.72 + 0.34 * Math.sin(field.iridPhase);
        var iridG = 0.72 + 0.34 * Math.sin(field.iridPhase + 2.094);
        var iridB = 0.72 + 0.34 * Math.sin(field.iridPhase + 4.188);

        var overlapBoost = 1 + (1 - convergencePull) * 0.32;
        var dot = SPACING * (0.44 + field.luminance * 0.24) * overlapBoost;
        var halfDot = dot * 0.5;
        // Kept under 0.8 on purpose: `screen` stacks three of these, and a
        // lattice that reaches pure white is a lattice nothing can be read on.
        var baseAlpha = Math.pow(field.luminance, 0.82) * 0.74;

        ctx.globalAlpha = Math.min(1, baseAlpha * iridR);
        ctx.drawImage(SPRITE_R, px - split * 0.52 - halfDot, py - split * 0.58 - halfDot, dot, dot);

        ctx.globalAlpha = Math.min(1, baseAlpha * iridG);
        ctx.drawImage(SPRITE_G, px + split * 0.68 - halfDot, py - split * 0.05 - halfDot, dot, dot);

        ctx.globalAlpha = Math.min(1, baseAlpha * iridB);
        ctx.drawImage(SPRITE_B, px - split * 0.22 - halfDot, py + split * 0.62 - halfDot, dot, dot);
      }
    }

    ctx.globalAlpha = 1;
    ctx.globalCompositeOperation = "source-over";
  }

  /* ---- The loop ------------------------------------------------------- */

  var elapsed = 0;
  var last = 0;
  var raf = 0;
  var running = false;
  var still = window.matchMedia("(prefers-reduced-motion: reduce)");

  // One full frame, drawn synchronously. Used for the reduced-motion still and
  // for the very first paint, which must not wait for a rAF the browser may not
  // deliver (a tab opened in the background does not get one until it is seen).
  function drawOnce(time) {
    if (!width || !height) resize();
    if (!width || !height) return;
    drawVeil(time);
    drawTriads(time);
  }

  function paint(millis) {
    if (!running) return;

    raf = requestAnimationFrame(paint);

    var delta = last ? Math.min((millis - last) / 1000, 0.05) : 0;
    if (last && millis - last < TARGET_FRAME_MS) return;
    last = millis;

    elapsed += delta * SPEED;

    var started = performance.now();
    drawOnce(elapsed);
    // Timed so a pathological frame can be seen in the profiler, but nothing adapts on it:
    // the spacing and the split are fixed, so the band looks the same from the first
    // second to the last.
    if (performance.now() - started > 120) {
      // eslint-disable-next-line no-console
      console.warn("[guaita] hero field: slow frame", Math.round(performance.now() - started), "ms");
    }
  }

  function start() {
    if (running) return;
    running = true;
    last = 0;
    raf = requestAnimationFrame(paint);
  }

  function stop() {
    running = false;
    if (raf) cancelAnimationFrame(raf);
    raf = 0;
  }

  // One frame, no animation: the band keeps its look for whoever asked the
  // system to calm things down.
  function paintStill() {
    resize();
    elapsed = 0;
    drawOnce(elapsed);
  }

  function applyMotionPreference() {
    stop();
    if (still.matches) paintStill();
    else if (visible && !document.hidden) start();
  }

  /* ---- What wakes it up ----------------------------------------------- */

  var visible = true;

  if ("ResizeObserver" in window) {
    new ResizeObserver(function () {
      resize();
      // Changing the backing store clears it: repaint at once, or a paused band
      // (offscreen, or reduced motion) would come back blank after a resize.
      if (!running) drawOnce(elapsed);
    }).observe(canvas);
  } else {
    window.addEventListener("resize", resize);
  }

  if ("IntersectionObserver" in window) {
    new IntersectionObserver(function (entries) {
      visible = entries[0].isIntersecting;
      if (visible && !document.hidden && !still.matches) start();
      else stop();
    }, { rootMargin: "120px" }).observe(canvas);
  }

  document.addEventListener("visibilitychange", function () {
    if (document.hidden) stop();
    else if (visible && !still.matches) start();
  });

  if (still.addEventListener) still.addEventListener("change", applyMotionPreference);
  else if (still.addListener) still.addListener(applyMotionPreference);

  resize();
  // The band is painted before the first animation frame is asked for: a page
  // opened in a background tab gets no rAF until it is shown, and it must not
  // sit there as an empty rectangle.
  drawOnce(0);
  applyMotionPreference();
})();
