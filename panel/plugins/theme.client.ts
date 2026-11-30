// SPDX-License-Identifier: GPL-3.0-only
// Applies the saved theme before the panel's first render.
export default defineNuxtPlugin(() => {
  useTheme().loadTheme();
});
