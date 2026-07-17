import { themes, applyTheme } from '@/lib/themes';

// Pre-paint theme application, to avoid a flash of the wrong palette before
// React mounts. This is imported in main.tsx before index.css.
//
// EBS-153: this file used to carry its OWN copy of the theme data — fonts for
// all 14 themes but colours for only 3 — so selecting any other theme painted
// obsidian's palette here and then corrected on mount, a visible flash. It also
// kept a hardcoded light-theme list that could drift from themes.ts's
// `category`. It now derives from the single source in lib/themes.ts and calls
// the same applyTheme the ThemeContext uses, so there is nothing to keep in
// sync — adding a theme is a one-file change.
const initializeTheme = () => {
  const savedId = localStorage.getItem('eightly-theme') || 'obsidian';
  const theme = themes.find((t) => t.id === savedId) ?? themes.find((t) => t.id === 'obsidian');
  if (theme) {
    applyTheme(theme);
  }
};

initializeTheme();

export default initializeTheme;
