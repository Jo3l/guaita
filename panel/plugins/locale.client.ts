// SPDX-License-Identifier: GPL-3.0-only
// Restores the saved language before the first render. Depends on the module plugin
// so that `$i18n` already exists.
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
