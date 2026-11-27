// SPDX-License-Identifier: GPL-3.0-only
// Restaura el idioma guardado antes del primer render. Depende del plugin del módulo
// para que `$i18n` ya exista.
export default defineNuxtPlugin({
  name: "guaita-locale",
  dependsOn: ["i18n:plugin"],
  setup(nuxtApp) {
    if (!import.meta.client) return;
    const saved = localStorage.getItem(LOCALE_STORAGE_KEY);
    if (!saved || !LOCALES.some((l) => l.code === saved)) return;
    const i18n = nuxtApp.$i18n as unknown as {
      locale: { value: string };
      setLocale: (code: string) => Promise<void>;
    };
    if (saved !== i18n.locale.value) void i18n.setLocale(saved);
  },
});
