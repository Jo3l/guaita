# Guaita — the public site

Static site for the project: plain HTML5, one stylesheet and a few small first-party scripts. There
is no build step, no framework, no package manager, no analytics and no request to any third-party
host. It works from `file://`, from a LAN web server, or from GitHub Pages, offline — the two
typefaces ship inside `assets/fonts/` rather than being fetched from a font CDN.

## Typefaces

- **Inter** sets the reading text (body, leads, buttons, tables); **Outfit** sets the headings and
  the large type only. Both are variable files, latin subset, served from this origin.
- Outfit is not a guess: the wordmark in `docs/brand/` is drawn, not typeset (the letters are
  strokes: monoline, 15 units on a 66-unit x-height, single-storey `a`, circular bowl, `t` with a
  curved foot). Measured against twelve geometric candidates on ink ratios (a/u/t/i width and
  height relative to the x-height) Outfit is the closest by a clear margin — 0.31 against 0.51 for
  Poppins and 0.74 for Montserrat, whose two-storey `a` is what made the headings look unrelated to
  the logo. It is still an approximation: no font ships the eye inside the `g`.
- They are the SIL Open Font License 1.1 releases, copied from Google Fonts; the licence text and the
  copyright line of each project sit next to the files (`assets/fonts/OFL-*.txt`). The fonts are not
  covered by the site's GPL-3.0-only: OFL keeps its own terms, which is why the notice travels with
  them.
- Regenerating them: `curl` the `css2` endpoint with a desktop user agent, take the `latin` block's
  `woff2` URL for each family, and drop it in with the name the stylesheet expects. Do not switch to
  a `<link>` to `fonts.googleapis.com`: that is a third-party request, and the footer says there are
  none.

## Preview locally

From this directory:

```bash
python3 -m http.server 8080
```

Then open <http://localhost:8080/>. Opening `index.html` directly in a browser also works; the
canonical and Open Graph URLs point at the published site, which is expected for a page opened from
disk.

To check it as it will be served under a project path (`/guaita/`), use any server that serves this
folder at that prefix — GitHub Pages does it for you after a push.

## Publishing

`.github/workflows/pages.yml` publishes this directory on every push to `main`, and on demand from
the Actions tab:

1. Repository **Settings → Pages → Build and deployment → Source: GitHub Actions**.
2. Push to `main`, or run the `pages` workflow manually.
3. The site lands at `https://<user>.github.io/<repo>/`.

The workflow uses `actions/configure-pages`, `actions/upload-pages-artifact` with `path: site`, and
`actions/deploy-pages`. Every internal link is relative, so the same files work at the domain root
and under a repository prefix.

## The URL the pages advertise

`<link rel="canonical">`, `og:url`, `og:image` and `sitemap.xml` carry absolute URLs under
`https://jo3l.github.io/guaita/`. If you publish somewhere else, replace that base in every file:

```bash
grep -rl 'https://jo3l.github.io/guaita/' . --include='*.html' --include='*.xml' --include='*.txt' \
  | xargs sed -i 's|https://jo3l.github.io/guaita/|https://example.com/|g'
```

Nothing else depends on the hostname: navigation, CSS and images are all relative.

## Layout

```
site/
├── index.html            home
├── features.html         the grouped feature set
├── inspector.html        traffic inspection, flows, simulator, DOM rules
├── enterprise.html       roles, API, audit, edge bans, the feed
├── security.html         the security model and its limits
├── install.html          docker run / compose, volume, ports, upgrades
├── router.html           MikroTik RouterOS (arm/v7) container
├── benchmarks.html       methodology + a table filled from assets/bench.json
├── 404.html              not found
├── docs/                 the wiki: overview, getting started, panel pages, hosts,
│                         TLS, Cloudflare Tunnel, rules, bans, streams, API
├── robots.txt
├── sitemap.xml
└── assets/
    ├── styles.css        the only stylesheet
    ├── site.js           menu + benchmark table, nothing else
    ├── hero-canvas.js    the animated halftone band behind the landing hero
    ├── header-glass.js   the header's refraction: builds the SVG displacement filter
    ├── fonts/            Inter + Outfit variable woff2 (latin) and their OFL notices
    ├── bench.json        results, written by the benchmark harness
    ├── favicon.svg       the eye of the g, alone: the mark of the collapsed sidebar
    ├── guaita-logo-vervet.svg  brand asset, copied from docs/brand/
    ├── guaita-logo-light.svg   brand asset, copied from docs/brand/
    └── screenshots/      four wireframe SVGs (layout sketches, not captures)
```

## The benchmark table

`assets/bench.json` ships with `"runs": []`, and the table stays empty while it is empty. A run is an
object with the columns the page renders:

```json
{
  "scenario": "inspected",
  "platform": "Ryzen 7 5800X · 8 cores · 32 GB",
  "rps": "—",
  "p50": "—",
  "p95": "—",
  "p99": "—",
  "date": "2026-12-13"
}
```

Append objects to `runs` and reload the page. Nothing on the site invents a number: if the file is
missing or cannot be read, the table says so and the methodology above it stays readable.

## The landing hero

`index.html` opens on a dark band (`section.hero.hero-canvas`) that carries the animated field and then
gives way to the page background; every other page keeps the plain light hero, so the effect never
sits under a paragraph or next to a form.

- `assets/hero-canvas.js` paints it: a silk fold sampled from 3D simplex noise, with a lattice of RGB
  triads riding on top. On a crest the three phosphors converge and bloom; on the slope they part and
  each one shows alone, which is what gives the band its iridescent shimmer. It is first-party and
  self-contained — no library, no font, no network call — because the footer promises no third-party
  scripts.
- The band dissolves through a **mask** on the canvas plus the same colour ramp in the section's own
  `background`; both read `var(--snow)`, so the foot of the hero is the page background in the light
  scheme and `#0b1220` in the dark one. A white overlay was tried first and left a grey film over the
  dots, because dots at 40 % opacity over white are fog.
- The scrim (`section.hero-canvas::before`) keeps the crests from washing out the headline: the type
  column sits on a gradient of the band's own colour with alpha, so contrast does not depend on which
  frame you catch. Measured against the worst pixel behind each block, with the text hidden:
  **13:1** for the headline, **10:1** for the lead, **5.5:1** for the fine print (mobile 16 / 12 / 9).
  Before it, the lead line sat on 226,232,240 — 1:1, unreadable.
- Behaviour, all of it in the script: it sizes to its own box (`ResizeObserver`), stops when it leaves
  the viewport or the tab is hidden, paints one still frame when `prefers-reduced-motion: reduce` is
  set, and thins the lattice out if frames start costing more than ~25 ms.
- Without JavaScript the canvas is empty and the section's gradient shows: dark band, same layout,
  nothing broken.

## The header's glass

Every page opens with the same bar: attached to the top and the sides, square, with a hairline under
it (`border-bottom: 1px solid var(--border)`) and **no painted rim** — no inset highlights, no glow.
What makes it glass is the filter and not a `backdrop-filter: blur()`: the blur smears, the filter
moves pixels.

- `assets/header-glass.js` is the panel's own engine (`panel/utils/hyalite.ts`, a port of hyalite
  v0.3.0, MIT) with the cache and the watchers left out. It renders a displacement map for the bar's
  exact box — R = x offset, G = y offset — with `filterUnits="userSpaceOnUse"`, so the offsets are
  real pixels, builds the filter from it and points `--guaita-glass` at it. The map is rebuilt only
  when the box changes (`ResizeObserver`, 120 ms debounce); one build is ~30 ms at 1400 px.
- **The bend is wider than the panel's, and it is the whole point.** `bevel` 24 px — the width of
  the band that bends — and `dispersion` 0.28 for the colour fringe at the edge. hyalite clamps the
  bevel to the corner radius so a rounded pane never creases at its corners; this bar is square,
  where that clamp would leave a 1 px band and no refraction at all, so the band is bounded by the
  bar's own height and the direction field keeps the corner turning smoothly.
- **The top edge does not bend.** The bar is glued to the viewport, so there is no backdrop above
  it: bending there only stretched the tint into a bright band that read as a glow. The map fades
  the displacement in over the first `bevel` px and leaves the bottom edge at full strength, which
  is where the page actually flows in.
- **The tint is `--snow` at 54 %, not the panel's 18 % of ink.** The landing hero is a dark band in
  both schemes and it scrolls behind this bar; with a clearer pane the dark menu dropped to 3.4:1
  over it. At 54 % the ink measures 5.2:1 against the darkest pixel of the backdrop (bar text
  hidden, clip captured, PNG decoded) — lower it only with that measurement again.
- **The refraction is Chromium-only.** Firefox reports support for `url()` in `backdrop-filter` and
  paints the bar unfiltered; Safari keeps the blur and drops the filter. The stylesheet therefore
  declares `blur(3px)` first and the filter second, and a browser without `backdrop-filter` at all
  gets the opaque snow bar. Without JavaScript the bar is a frosted strip — the effect is a finish,
  never the thing that makes the header usable.

## Theme

- The site opens in **dark** by default, whatever the OS asks for. `<html data-theme="dark">`
  carries that default even without JavaScript, and the inline script in the head replaces it with
  the stored `guaita-theme` (`light` or `dark`) before the first paint, so a visitor who chose light
  never sees a dark flash. `assets/site.js` binds the sun/moon button after GitHub in the header:
  it stays hidden in the markup until the script runs, and a click flips `data-theme`, saves the
  preference and moves `meta[name="theme-color"]` with it (`#0b1220` dark, `#f8fafc` light).
- The icon shows the theme a click switches **to**: a sun while dark, a moon while light.
- `styles.css` does not use `prefers-color-scheme`: the light tokens are the base and every dark
  rule is keyed to `:root[data-theme="dark"]` (plus `color-scheme` per theme for native controls).
  When adding a page, copy the head bootstrap, `<html data-theme="dark">`, the dark `theme-color`
  meta and the toggle `<li>`; without the bootstrap a visitor who saved light gets dark until the
  script loads.

## The images

`assets/screenshots/*.svg` are **wireframes** — grey placeholder blocks, dashed outlines and a
`WIREFRAME` badge — drawn to show layout without pretending to be screenshots of a running
installation. The captions say so. Do not replace them with mocked-up "screenshots"; if real captures
are ever added, they should be labelled as such and re-taken when the interface changes.

## Editing

- One `<h1>` per page, sections in `<main>`, `header`/`nav`/`footer` as landmarks, skip link first.
- Keep internal links relative (`docs/hosts.html`, not `/docs/hosts.html`), so a repository prefix
  does not break them.
- The icon set is hand-written inline SVG with `stroke="currentColor"`; no icon font, no sprite sheet.
- `styles.css` carries light and dark values for surfaces and text; the brand colours (turquoise,
  deep teal, coral) keep the same values in both themes. The theme is a stored preference (dark by
  default), not a `prefers-color-scheme` query: see **Theme**.
- If you add a page: create the HTML, add it to `sitemap.xml`, add it to the navigation in the other
  pages, and to the documentation sidebar if it lives under `docs/`.

## Licence

The site is part of Guaita and is licensed GPL-3.0-only, like the rest of the project. The logo is in
`docs/brand/` at the repository root.
