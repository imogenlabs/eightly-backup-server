const themeFonts: Record<string, { sans: string; mono: string; googleImport: string; fontFeatureSettings?: string }> = {
  obsidian:          { sans: "'Inter', system-ui, sans-serif", mono: "'JetBrains Mono', ui-monospace, monospace", googleImport: 'Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500', fontFeatureSettings: '"calt","kern","liga","ss03"' },
  'eightly-light':   { sans: "'Inter', system-ui, sans-serif", mono: "'JetBrains Mono', ui-monospace, monospace", googleImport: 'Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500', fontFeatureSettings: '"calt","kern","liga","ss03"' },
  terraform:         { sans: "'Plus Jakarta Sans', system-ui, sans-serif", mono: "'Source Code Pro', ui-monospace, monospace", googleImport: 'Plus+Jakarta+Sans:wght@400;500;600;700&family=Source+Code+Pro:wght@400;500' },
  graphite:          { sans: "'Space Grotesk', system-ui, sans-serif", mono: "'IBM Plex Mono', ui-monospace, monospace", googleImport: 'Space+Grotesk:wght@300;400;500;600;700&family=IBM+Plex+Mono:wght@400;500', fontFeatureSettings: '"ss01"' },
  midnight:          { sans: "'DM Sans', system-ui, sans-serif", mono: "'Fira Code', ui-monospace, monospace", googleImport: 'DM+Sans:wght@400;500;600;700&family=Fira+Code:wght@400;500' },
  slate:             { sans: "'Outfit', system-ui, sans-serif", mono: "'JetBrains Mono', ui-monospace, monospace", googleImport: 'Outfit:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500' },
  'neumorphic-dark': { sans: "'Rubik', system-ui, sans-serif", mono: "'Source Code Pro', ui-monospace, monospace", googleImport: 'Rubik:wght@400;500;600;700&family=Source+Code+Pro:wght@400;500' },
  'purple-gradient': { sans: "'Nunito Sans', system-ui, sans-serif", mono: "'Source Code Pro', ui-monospace, monospace", googleImport: 'Nunito+Sans:wght@400;500;600;700&family=Source+Code+Pro:wght@400;500' },
  'sunset-orange':   { sans: "'Rubik', system-ui, sans-serif", mono: "'JetBrains Mono', ui-monospace, monospace", googleImport: 'Rubik:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500' },
  'high-contrast':   { sans: "'Atkinson Hyperlegible', system-ui, sans-serif", mono: "'JetBrains Mono', ui-monospace, monospace", googleImport: 'Atkinson+Hyperlegible:wght@400;700&family=JetBrains+Mono:wght@400;500' },
  'minimal-clean':   { sans: "'Inter', system-ui, sans-serif", mono: "'Fira Code', ui-monospace, monospace", googleImport: 'Inter:wght@400;500;600;700&family=Fira+Code:wght@400;500' },
  cyberpunk:         { sans: "'Orbitron', system-ui, sans-serif", mono: "'Share Tech Mono', ui-monospace, monospace", googleImport: 'Orbitron:wght@400;500;600;700&family=Share+Tech+Mono' },
  nord:              { sans: "'Nunito', system-ui, sans-serif", mono: "'Fira Code', ui-monospace, monospace", googleImport: 'Nunito:wght@400;500;600;700&family=Fira+Code:wght@400;500' },
  dracula:           { sans: "'Fira Sans', system-ui, sans-serif", mono: "'Fira Code', ui-monospace, monospace", googleImport: 'Fira+Sans:wght@400;500;600;700&family=Fira+Code:wght@400;500' },
};

const themeColors: Record<string, Record<string, string>> = {
  obsidian: { primary: '#fafafa', primaryHover: '#e4e4e7', secondary: '#27272a', background: '#09090b', surface: '#18181b', surfaceHover: '#27272a', text: '#fafafa', textMuted: '#a1a1aa', border: '#27272a', success: '#22c55e', warning: '#eab308', error: '#ef4444' },
  'eightly-light': { primary: '#18181b', primaryHover: '#27272a', secondary: '#f4f4f5', background: '#ffffff', surface: '#f4f4f5', surfaceHover: '#e4e4e7', text: '#09090b', textMuted: '#71717a', border: '#e4e4e7', success: '#16a34a', warning: '#ca8a04', error: '#dc2626' },
  'neumorphic-dark': { primary: '#6366f1', primaryHover: '#8b5cf6', secondary: '#8b5cf6', background: '#0f172a', surface: '#1e293b', surfaceHover: '#334155', text: '#f8fafc', textMuted: '#cbd5e1', border: '#475569', success: '#10b981', warning: '#f59e0b', error: '#ef4444' },
};

const initializeTheme = () => {
  const savedTheme = localStorage.getItem('eightly-theme') || 'obsidian';
  const colors = themeColors[savedTheme] || themeColors['obsidian'];

  const root = document.documentElement;
  Object.entries(colors).forEach(([key, value]) => {
    root.style.setProperty(`--color-${key}`, value);
  });

  const fonts = themeFonts[savedTheme] || themeFonts['obsidian'];
  if (fonts) {
    root.style.setProperty('--font-sans', fonts.sans);
    root.style.setProperty('--font-mono', fonts.mono);

    if (fonts.fontFeatureSettings) {
      root.style.fontFeatureSettings = fonts.fontFeatureSettings;
    }

    const link = document.createElement('link');
    link.id = 'theme-google-fonts';
    link.rel = 'stylesheet';
    link.href = `https://fonts.googleapis.com/css2?family=${fonts.googleImport}&display=swap`;
    document.head.appendChild(link);
  }

  document.body.style.backgroundColor = colors.background || '#0a0a0b';
  document.body.style.color = colors.text || '#fafafa';
  document.body.className = `theme-${savedTheme}`;

  const lightThemes = ['purple-gradient', 'eightly-light'];
  if (!lightThemes.includes(savedTheme)) {
    document.documentElement.classList.add('dark');
  }
};

initializeTheme();

export default initializeTheme;
