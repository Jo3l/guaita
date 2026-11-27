// SPDX-License-Identifier: GPL-3.0-only
// Aplica el tema guardado antes del primer render del panel.
export default defineNuxtPlugin(() => {
  useTheme().loadTheme();
});
