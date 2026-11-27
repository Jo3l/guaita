// https://nuxt.com/docs/api/configuration/nuxt-config
export default defineNuxtConfig({
  compatibilityDate: "2025-01-01",
  ssr: false,
  telemetry: false,
  devtools: { enabled: false },

  css: ["@mdi/font/css/materialdesignicons.min.css", "~/assets/scss/main.scss"],

  modules: ["@nuxtjs/i18n"],

  // Multi-idioma sin prefijo en la URL (/admin/ sigue siendo la raíz): el idioma
  // se elige en Configuración y se guarda en localStorage. Inglés por defecto.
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

  // El panel vive en /admin/ y la API en /admin/api/ (mismo origen, sin CORS).
  app: {
    baseURL: "/admin/",
    head: {
      title: "Guaita",
      meta: [{ name: "viewport", content: "width=device-width, initial-scale=1" }],
      link: [{ rel: "icon", href: "data:," }],
    },
  },

  // Solo en desarrollo: nginx también sirve /admin/api; esto permite entrar directo por :3000.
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
