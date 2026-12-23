// SPDX-License-Identifier: GPL-3.0-only
// v1 themes: tron, sark, florida, the two RustGrid themes and the two Vervet ones
// (light/dark are separate entries).
const THEMES = [
  "tron",
  "sark",
  "florida",
  "rustgrid-light",
  "rustgrid-dark",
  "vervet-light",
  "vervet-dark",
] as const;
export type ThemeId = (typeof THEMES)[number];

export const THEME_META: Record<
  ThemeId,
  { name: string; description: string; bg: string; accent: string }
> = {
  tron: { name: "Tron", description: "Neón azul sobre negro", bg: "#080810", accent: "#00d4ff" },
  sark: { name: "Sark", description: "Neón rojo/púrpura", bg: "#0d080d", accent: "#cc0077" },
  florida: {
    name: "Florida",
    description: "Miami sunset: violeta, rosa y naranja",
    bg: "#0b0c12",
    accent: "#7a5cff",
  },
  "rustgrid-light": {
    name: "RustGrid Light",
    description: "Gris neutro y óxido sobre claro",
    bg: "#ededef",
    accent: "#b3491c",
  },
  "rustgrid-dark": {
    name: "RustGrid Dark",
    description: "Gris neutro y óxido sobre oscuro",
    bg: "#1c1c1e",
    accent: "#f07c42",
  },
  "vervet-light": {
    name: "Vervet Light",
    description: "Turquesa y coral sobre blanco nieve",
    bg: "#f8fafc",
    accent: "#0f766e",
  },
  "vervet-dark": {
    name: "Vervet Dark",
    description: "Turquesa y coral sobre azul noche",
    bg: "#0f172a",
    accent: "#2dd4bf",
  },
};

const STORAGE_KEY = "guaita-theme";

/**
 * First run has nothing saved: open in the neutral light palette instead of neon on
 * black. Any choice made in Settings wins from then on.
 */
export const DEFAULT_THEME: ThemeId = "rustgrid-light";

export function useTheme() {
  const currentTheme = useState<ThemeId>("theme", () => DEFAULT_THEME);

  function setTheme(id: ThemeId) {
    currentTheme.value = id;
    if (import.meta.client) {
      document.documentElement.setAttribute("data-theme", id);
      localStorage.setItem(STORAGE_KEY, id);
    }
  }

  function loadTheme() {
    if (!import.meta.client) return;
    const saved = localStorage.getItem(STORAGE_KEY) as ThemeId | null;
    setTheme(saved && THEMES.includes(saved) ? saved : DEFAULT_THEME);
  }

  return { currentTheme, setTheme, loadTheme, themes: THEMES, THEME_META };
}
