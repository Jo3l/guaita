// https://nuxt.com/docs/api/configuration/nuxt-config
// The panel lives at /admin/ and the API at /admin/api/ (same origin, no CORS). Public files
// are served under the same prefix, so the favicon URL is derived from it instead of being
// written twice.
const BASE_URL = "/admin/";

export default defineNuxtConfig({
  compatibilityDate: "2025-01-01",
  ssr: false,
  telemetry: false,
  devtools: { enabled: false },

  css: ["@mdi/font/css/materialdesignicons.min.css", "~/assets/scss/main.scss"],

  modules: [
    "@nuxtjs/i18n",
    // The UI kit is a development aid (every S* component on one page). It is a route only
    // while `nuxt dev` runs — the one dev.sh starts — and no /admin/components is generated
    // into the image, so it cannot be reached in production.
    (_options, nuxt) => {
      nuxt.hook("pages:extend", (pages) => {
        if (nuxt.options.dev) return;
        const kit = pages.findIndex((page) => page.path === "/components");
        if (kit !== -1) pages.splice(kit, 1);
      });
    },
  ],

  // Multi-language with no URL prefix (/admin/ is still the root): the language
  // is chosen in Settings and stored in localStorage. English by default.
  i18n: {
    strategy: "no_prefix",
    defaultLocale: "en",
    locales: [
      { code: "en", name: "English", file: "en.json" },
      { code: "es", name: "Español", file: "es.json" },
    ],
    langDir: "locales",
    detectBrowserLanguage: false,
    bundle: { optimizeTranslationDirective: false },
  },

  // The panel lives at /admin/ and the API at /admin/api/ (same origin, no CORS).
  app: {
    baseURL: BASE_URL,
    head: {
      title: "Guaita",
      meta: [{ name: "viewport", content: "width=device-width, initial-scale=1" }],
      // The eye of the g, the same file the landing serves: the ring stays put and the iris
      // looks around and blinks. It is a real favicon now, so the tab is recognisable instead
      // of the empty data: URI that used to suppress the browser's default request.
      link: [{ rel: "icon", type: "image/svg+xml", href: `${BASE_URL}favicon.svg` }],
      script: [
        {
          // Client-only build: without this the first paint has no `--s-*` variables at
          // all. The plugin corrects an unknown saved id right after hydration.
          innerHTML:
            'try{var t=localStorage.getItem("guaita-theme")||"rustgrid-light";' +
            "document.documentElement.dataset.theme=t}" +
            'catch(e){document.documentElement.dataset.theme="rustgrid-light"}',
        },
      ],
    },
  },

  // Development only: nginx also serves /admin/api; this allows entering directly through :3000.
  // Polling and the ignore lists keep the watcher cheap on machines where other projects (or many
  // code-server windows) have filled the kernel's inotify budget: Nuxt, Nitro and Vite then poll
  // the sources instead of spending one inotify watch per file in node_modules. Builds do not
  // watch files, so these options are harmless outside dev.
  watchers: {
    chokidar: {
      usePolling: true,
      interval: 400,
      ignored: ["**/node_modules/**", "**/.nuxt/**", "**/.output/**", "**/.git/**"],
    },
  },
  vite: {
    server: {
      watch: {
        usePolling: true,
        interval: 400,
        ignored: ["**/node_modules/**", "**/.nuxt/**", "**/.output/**", "**/.git/**"],
      },
      proxy: {
        "/admin/api": {
          target: "http://127.0.0.1:3080",
          changeOrigin: true,
          rewrite: (path) => path.replace(/^\/admin/, ""),
        },
      },
    },
  },
})
