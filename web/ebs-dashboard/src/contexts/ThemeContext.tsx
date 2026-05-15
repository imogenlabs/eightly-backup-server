import React, { createContext, useContext, useState, useEffect } from 'react';
import { themes, type Theme, applyTheme } from '@/lib/themes';

interface ThemeContextType {
  theme: string;
  setTheme: (themeId: string) => void;
  themeConfig: Theme | null;
  availableThemes: Theme[];
}

const ThemeContext = createContext<ThemeContextType | null>(null);

export const ThemeProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [theme, setThemeState] = useState<string>(() => {
    const saved = localStorage.getItem('eightly-theme');
    if (saved && themes.find(t => t.id === saved)) {
      return saved;
    }
    return 'obsidian';
  });

  const setTheme = (newThemeId: string) => {
    const themeConfig = themes.find(t => t.id === newThemeId);
    if (themeConfig) {
      setThemeState(newThemeId);
      localStorage.setItem('eightly-theme', newThemeId);
      // Apply the theme immediately
      applyTheme(themeConfig);
    }
  };

  // Apply theme immediately when component mounts
  useEffect(() => {
    const themeConfig = themes.find(t => t.id === theme);
    if (themeConfig) {
      applyTheme(themeConfig);
    }
  }, [theme]);

  const currentThemeConfig = themes.find(t => t.id === theme) || null;

  const contextValue: ThemeContextType = {
    theme,
    setTheme,
    themeConfig: currentThemeConfig,
    availableThemes: themes
  };

  return (
    <ThemeContext value={contextValue}>
      {children}
    </ThemeContext>
  );
};

export const useTheme = () => {
  const context = useContext(ThemeContext);
  if (!context) {
    throw new Error('useTheme must be used within ThemeProvider');
  }
  return context;
};