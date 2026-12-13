# Guaita — the public site

Static site for the project: plain HTML5, one stylesheet, one small script. There is no build step,
no framework, no package manager, no analytics and no request to any third-party host. It works from
`file://`, from a LAN web server, or from GitHub Pages, offline.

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
├── docs/                 the wiki: overview, getting started, hosts, TLS, rules,
│                         bans, streams, API
├── robots.txt
├── sitemap.xml
└── assets/
    ├── styles.css        the only stylesheet
    ├── site.js           menu + benchmark table, nothing else
    ├── bench.json        results, written by the benchmark harness
    ├── favicon.svg
    ├── guaita-wordmark.svg   static wordmark used in the header and footer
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
  deep teal, coral) keep the same values in both schemes.
- If you add a page: create the HTML, add it to `sitemap.xml`, add it to the navigation in the other
  pages, and to the documentation sidebar if it lives under `docs/`.

## Licence

The site is part of Guaita and is licensed GPL-3.0-only, like the rest of the project. The logo is in
`docs/brand/` at the repository root.
