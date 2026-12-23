// SPDX-License-Identifier: GPL-3.0-only
// Available languages. The preference is stored in this browser (localStorage);
// it does not travel to the server, same as the theme.
export const LOCALES = [
  { code: "en", name: "English" },
  { code: "es", name: "Español" },
] as const;

export type LocaleCode = (typeof LOCALES)[number]["code"];

export const LOCALE_STORAGE_KEY = "guaita-locale";

export function useAppLocale() {
  const { locale, setLocale } = useI18n();

  async function apply(code: string) {
    if (!LOCALES.some((l) => l.code === code)) return;
    await setLocale(code as LocaleCode);
    if (import.meta.client) localStorage.setItem(LOCALE_STORAGE_KEY, code);
  }

  return { locale, apply, locales: LOCALES };
}
