// https://nuxt.com/docs/api/configuration/nuxt-config
export default defineNuxtConfig({
  compatibilityDate: "2025-01-01",
  ssr: false,
  telemetry: false,
  devtools: { enabled: false },

  css: ["@mdi/font/css/materialdesignicons.min.css", "~/assets/scss/main.scss"],

  modules: ["@nuxtjs/i18n"],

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
    baseURL: "/admin/",
    head: {
      title: "Guaita",
      meta: [{ name: "viewport", content: "width=device-width, initial-scale=1" }],
      link: [{ rel: "icon", href: "data:," }],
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
  vite: {
    server: {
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
