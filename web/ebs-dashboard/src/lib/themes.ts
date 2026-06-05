export type Theme = {
  id: string
  name: string
  description: string
  author: string
  category: 'dark' | 'light' | 'high-contrast'
  isPremium?: boolean
  preview: string
  colors: {
    // Base colors
    background: string
    foreground: string
    card: string
    cardForeground: string
    popover: string
    popoverForeground: string
    primary: string
    primaryForeground: string
    secondary: string
    secondaryForeground: string
    muted: string
    mutedForeground: string
    accent: string
    accentForeground: string
    destructive: string
    destructiveForeground: string
    border: string
    input: string
    ring: string
    
    // Custom colors for Eight.ly
    success: string
    warning: string
    info: string
    containerRunning: string
    containerStopped: string
    containerPaused: string
    
    // Chart colors
    chart1: string
    chart2: string
    chart3: string
    chart4: string
    chart5: string

    // Sidebar colors (optional)
    sidebar?: string
    sidebarForeground?: string
    sidebarPrimary?: string
    sidebarPrimaryForeground?: string
    sidebarAccent?: string
    sidebarAccentForeground?: string
    sidebarBorder?: string
    sidebarRing?: string
  }
  fonts?: {
    sans: string
    mono?: string
    googleImport?: string
    fontFeatureSettings?: string
  }
  effects?: {
    radius: string
    shadowSm?: string
    shadow?: string
    shadowMd?: string
    shadowLg?: string
    shadowXl?: string
    blur?: string
  }
}

export const themes: Theme[] = [
  {
    id: 'obsidian',
    name: 'Obsidian',
    description: 'Eight.ly brand dark. Zinc neutrals, monochrome CTAs, blue (#2563eb) only on focus and links.',
    author: 'Eight.ly',
    category: 'dark',
    preview: '/themes/obsidian.png',
    colors: {
      background: '#09090b',
      foreground: '#fafafa',
      card: '#18181b',
      cardForeground: '#fafafa',
      popover: '#18181b',
      popoverForeground: '#fafafa',
      primary: '#fafafa',
      primaryForeground: '#09090b',
      secondary: '#27272a',
      secondaryForeground: '#fafafa',
      muted: '#18181b',
      mutedForeground: '#a1a1aa',
      accent: '#27272a',
      accentForeground: '#fafafa',
      destructive: '#ef4444',
      destructiveForeground: '#fafafa',
      border: '#27272a',
      input: '#27272a',
      ring: '#2563eb',
      success: '#22c55e',
      warning: '#eab308',
      info: '#2563eb',
      containerRunning: '#22c55e',
      containerStopped: '#ef4444',
      containerPaused: '#eab308',
      chart1: '#2563eb',
      chart2: '#22c55e',
      chart3: '#eab308',
      chart4: '#a78bfa',
      chart5: '#f97316',
    },
    fonts: {
      sans: "'Inter', system-ui, sans-serif",
      mono: "'JetBrains Mono', ui-monospace, monospace",
      googleImport: 'Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500',
      fontFeatureSettings: '"calt", "kern", "liga", "ss03"',
    },
    effects: {
      radius: '0.5rem',
    }
  },
  {
    id: 'eightly-light',
    name: 'Eight.ly Light',
    description: 'Eight.ly brand light. White surfaces, zinc neutrals, monochrome CTAs, blue (#2563eb) only on focus and links.',
    author: 'Eight.ly',
    category: 'light',
    preview: '/themes/eightly-light.png',
    colors: {
      background: '#ffffff',
      foreground: '#09090b',
      card: '#f4f4f5',
      cardForeground: '#09090b',
      popover: '#ffffff',
      popoverForeground: '#09090b',
      primary: '#18181b',
      primaryForeground: '#fafafa',
      secondary: '#f4f4f5',
      secondaryForeground: '#09090b',
      muted: '#f4f4f5',
      mutedForeground: '#71717a',
      accent: '#f4f4f5',
      accentForeground: '#09090b',
      destructive: '#dc2626',
      destructiveForeground: '#fafafa',
      border: '#e4e4e7',
      input: '#e4e4e7',
      ring: '#2563eb',
      success: '#16a34a',
      warning: '#ca8a04',
      info: '#2563eb',
      containerRunning: '#16a34a',
      containerStopped: '#dc2626',
      containerPaused: '#ca8a04',
      chart1: '#2563eb',
      chart2: '#16a34a',
      chart3: '#ca8a04',
      chart4: '#7c3aed',
      chart5: '#ea580c',
    },
    fonts: {
      sans: "'Inter', system-ui, sans-serif",
      mono: "'JetBrains Mono', ui-monospace, monospace",
      googleImport: 'Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500',
      fontFeatureSettings: '"calt", "kern", "liga", "ss03"',
    },
    effects: {
      radius: '0.5rem',
    }
  },
  {
    id: 'terraform',
    name: 'Terraform',
    description: 'Enterprise infrastructure. True black, emerald green accent, per-section color identity.',
    author: 'Eight.ly',
    category: 'dark',
    preview: '/themes/terraform.png',
    colors: {
      background: '#000000',
      foreground: '#ffffff',
      card: '#15181e',
      cardForeground: '#e4e4e7',
      popover: '#1f232b',
      popoverForeground: '#ffffff',
      primary: '#3ecf8e',
      primaryForeground: '#000000',
      secondary: '#1f232b',
      secondaryForeground: '#b2b6bd',
      muted: '#1f232b',
      mutedForeground: '#656a76',
      accent: '#1f232b',
      accentForeground: '#ffffff',
      destructive: '#ef4444',
      destructiveForeground: '#ffffff',
      border: '#252830',
      input: '#1f232b',
      ring: '#3ecf8e',
      success: '#3ecf8e',
      warning: '#f59e0b',
      info: '#0a72ef',
      containerRunning: '#3ecf8e',
      containerStopped: '#ef4444',
      containerPaused: '#f59e0b',
      chart1: '#3ecf8e',
      chart2: '#0a72ef',
      chart3: '#7b42bc',
      chart4: '#14c6cb',
      chart5: '#f59e0b',
    },
    fonts: {
      sans: "'Plus Jakarta Sans', system-ui, sans-serif",
      mono: "'Source Code Pro', ui-monospace, monospace",
      googleImport: 'Plus+Jakarta+Sans:wght@400;500;600;700&family=Source+Code+Pro:wght@400;500',
    },
    effects: {
      radius: '0.75rem',
    }
  },
  {
    id: 'graphite',
    name: 'Graphite',
    description: 'Industrial gray. No chromatic accent. Status communicated through semantic colors only.',
    author: 'Eight.ly',
    category: 'dark',
    preview: '/themes/graphite.png',
    colors: {
      background: '#1a1a1a',
      foreground: '#d9d9d9',
      card: '#202020',
      cardForeground: '#d9d9d9',
      popover: '#2a2a2a',
      popoverForeground: '#d9d9d9',
      primary: '#a0a0a0',
      primaryForeground: '#1a1a1a',
      secondary: '#2a2a2a',
      secondaryForeground: '#a0a0a0',
      muted: '#2a2a2a',
      mutedForeground: '#808080',
      accent: '#2a2a2a',
      accentForeground: '#d9d9d9',
      destructive: '#e06666',
      destructiveForeground: '#ffffff',
      border: '#353535',
      input: '#2a2a2a',
      ring: '#a0a0a0',
      success: '#6aad6a',
      warning: '#c9a84c',
      info: '#7a9ec2',
      containerRunning: '#6aad6a',
      containerStopped: '#e06666',
      containerPaused: '#c9a84c',
      chart1: '#a0a0a0',
      chart2: '#808080',
      chart3: '#6aad6a',
      chart4: '#c9a84c',
      chart5: '#7a9ec2',
    },
    fonts: {
      sans: "'Space Grotesk', system-ui, sans-serif",
      mono: "'IBM Plex Mono', ui-monospace, monospace",
      googleImport: 'Space+Grotesk:wght@300;400;500;600;700&family=IBM+Plex+Mono:wght@400;500',
      fontFeatureSettings: '"ss01"',
    },
    effects: {
      radius: '0.375rem',
    }
  },
  {
    id: 'midnight',
    name: 'Midnight',
    description: 'OLED black with warm amber accent. Monospace power tool aesthetic.',
    author: 'Eight.ly',
    category: 'dark',
    preview: '/themes/midnight.png',
    colors: {
      background: '#121113',
      foreground: '#c1c1c1',
      card: '#1a1a1c',
      cardForeground: '#c1c1c1',
      popover: '#222224',
      popoverForeground: '#c1c1c1',
      primary: '#e78a53',
      primaryForeground: '#121113',
      secondary: '#222224',
      secondaryForeground: '#888888',
      muted: '#222224',
      mutedForeground: '#555555',
      accent: '#222224',
      accentForeground: '#c1c1c1',
      destructive: '#ef4444',
      destructiveForeground: '#ffffff',
      border: '#2a2a2c',
      input: '#222224',
      ring: '#e78a53',
      success: '#22c55e',
      warning: '#e78a53',
      info: '#60a5fa',
      containerRunning: '#22c55e',
      containerStopped: '#ef4444',
      containerPaused: '#e78a53',
      chart1: '#e78a53',
      chart2: '#22c55e',
      chart3: '#60a5fa',
      chart4: '#a78bfa',
      chart5: '#f97316',
    },
    fonts: {
      sans: "'DM Sans', system-ui, sans-serif",
      mono: "'Fira Code', ui-monospace, monospace",
      googleImport: 'DM+Sans:wght@400;500;600;700&family=Fira+Code:wght@400;500',
    },
    effects: {
      radius: '0.75rem',
    }
  },
  {
    id: 'slate',
    name: 'Slate',
    description: 'Navy-tinted dark with indigo accent. Premium SaaS polish.',
    author: 'Eight.ly',
    category: 'dark',
    preview: '/themes/slate.png',
    colors: {
      background: '#0f1117',
      foreground: '#f8fafc',
      card: '#161b25',
      cardForeground: '#f1f5f9',
      popover: '#1c2333',
      popoverForeground: '#f8fafc',
      primary: '#6366f1',
      primaryForeground: '#ffffff',
      secondary: '#1c2333',
      secondaryForeground: '#94a3b8',
      muted: '#1c2333',
      mutedForeground: '#64748b',
      accent: '#1c2333',
      accentForeground: '#f8fafc',
      destructive: '#ef4444',
      destructiveForeground: '#ffffff',
      border: '#2a3346',
      input: '#1c2333',
      ring: '#6366f1',
      success: '#22c55e',
      warning: '#eab308',
      info: '#6366f1',
      containerRunning: '#22c55e',
      containerStopped: '#ef4444',
      containerPaused: '#eab308',
      chart1: '#6366f1',
      chart2: '#818cf8',
      chart3: '#22c55e',
      chart4: '#f97316',
      chart5: '#ec4899',
    },
    fonts: {
      sans: "'Outfit', system-ui, sans-serif",
      mono: "'JetBrains Mono', ui-monospace, monospace",
      googleImport: 'Outfit:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500',
    },
    effects: {
      radius: '0.5rem',
    }
  },
  {
    id: 'neumorphic-dark',
    name: 'Eight.ly Classic',
    description: 'Legacy dark theme with purple glow effects',
    author: 'Eight.ly',
    category: 'dark',
    preview: '/themes/neumorphic-dark.png',
    colors: {
      // Modern gradient-based backgrounds with deep purples
      background: '#0f0f23',        // Deep navy-purple base
      foreground: '#f8fafc',        // Pure white for maximum contrast
      card: '#1e293b',              // Gradient will be applied via CSS
      cardForeground: '#f1f5f9',    // Slightly off-white for readability
      popover: '#1e293b',           // Consistent with cards
      popoverForeground: '#f1f5f9', 
      
      // Enhanced primary colors with gradient support
      primary: '#6366f1',           // Base indigo for fallback
      primaryForeground: '#f8fafc', 
      secondary: '#8b5cf6',         // Enhanced purple secondary
      secondaryForeground: '#f1f5f9',
      
      // Purple-enhanced hierarchy
      muted: '#334155',             // Dark slate with purple undertones
      mutedForeground: '#cbd5e1',   // Cool gray text
      accent: '#a855f7',            // Bright purple accent
      accentForeground: '#f8fafc',  
      
      // Modernized semantic colors with gradients
      destructive: '#ef4444',       
      destructiveForeground: '#fef2f2',
      border: '#475569',            // Will be enhanced with gradient in CSS
      input: '#334155',             
      ring: '#8b5cf6',              // Purple focus rings
      
      // Eight.ly specific with gradient enhancements
      success: '#10b981',           // Emerald green
      warning: '#f59e0b',           // Warm amber
      info: '#06b6d4',              // Bright cyan
      containerRunning: '#10b981',  
      containerStopped: '#ef4444',  
      containerPaused: '#f59e0b',   
      
      // Enhanced chart colors with purple focus
      chart1: '#6366f1',            // Indigo
      chart2: '#8b5cf6',            // Purple  
      chart3: '#a855f7',            // Bright purple
      chart4: '#10b981',            // Emerald
      chart5: '#06b6d4',            // Cyan
    },
    fonts: {
      sans: "'Rubik', system-ui, sans-serif",
      mono: "'Source Code Pro', ui-monospace, monospace",
      googleImport: 'Rubik:wght@400;500;600;700&family=Source+Code+Pro:wght@400;500',
    },
    effects: {
      radius: '1rem',               // More modern, larger radius
      // Enhanced shadow system with purple undertones
      shadowSm: 'inset 2px 2px 6px rgba(0,0,0,0.4), inset -1px -1px 3px rgba(139,92,246,0.1)',
      shadow: '0 8px 32px rgba(99,102,241,0.15), 0 4px 16px rgba(139,92,246,0.1), inset 0 1px 0 rgba(255,255,255,0.05)',
      shadowMd: '0 12px 48px rgba(99,102,241,0.25), 0 6px 24px rgba(139,92,246,0.2), inset 0 1px 0 rgba(255,255,255,0.1)',
      shadowLg: '0 16px 64px rgba(99,102,241,0.3), 0 8px 32px rgba(139,92,246,0.25), inset 0 2px 0 rgba(255,255,255,0.1)',
      shadowXl: '0 24px 96px rgba(99,102,241,0.4), 0 12px 48px rgba(139,92,246,0.3)',
      blur: 'blur(16px)',           // Enhanced blur for glassmorphic elements
    }
  },
  {
    id: 'purple-gradient',
    name: 'Aurora',
    description: 'Signature light theme with elegant purple gradients and modern aesthetics',
    author: 'Eight.ly',
    category: 'light',
    preview: '/themes/purple-gradient.png',
    colors: {
      background: 'linear-gradient(135deg, rgb(255, 255, 255) 0%, rgb(245, 243, 255) 25%, rgb(224, 215, 255) 60%, rgb(168, 145, 255) 100%)',
      foreground: 'rgb(30, 41, 59)',
      card: 'rgba(255, 255, 255, 0.95)',
      cardForeground: 'rgb(30, 41, 59)',
      popover: 'rgba(255, 255, 255, 0.98)',
      popoverForeground: 'rgb(30, 41, 59)',
      primary: 'rgb(147, 51, 234)',
      primaryForeground: 'rgb(255, 255, 255)',
      secondary: 'rgba(147, 51, 234, 0.1)',
      secondaryForeground: 'rgb(147, 51, 234)',
      muted: 'rgba(147, 51, 234, 0.05)',
      mutedForeground: 'rgb(100, 116, 139)',
      accent: 'rgba(147, 51, 234, 0.1)',
      accentForeground: 'rgb(147, 51, 234)',
      destructive: 'rgb(239, 68, 68)',
      destructiveForeground: 'rgb(255, 255, 255)',
      border: 'rgba(147, 51, 234, 0.2)',
      input: 'rgba(255, 255, 255, 0.8)',
      ring: 'rgb(147, 51, 234)',
      success: 'rgb(34, 197, 94)',
      warning: 'rgb(245, 158, 11)',
      info: 'rgb(59, 130, 246)',
      containerRunning: 'rgb(34, 197, 94)',
      containerStopped: 'rgb(239, 68, 68)',
      containerPaused: 'rgb(245, 158, 11)',
      chart1: 'rgb(147, 51, 234)',
      chart2: 'rgb(168, 145, 255)',
      chart3: 'rgb(196, 181, 253)',
      chart4: 'rgb(221, 214, 254)',
      chart5: 'rgb(237, 233, 254)',
      
      // Sidebar-specific variables (shadcn/ui standard)
      sidebar: 'rgba(255, 255, 255, 0.95)',
      sidebarForeground: 'rgb(30, 41, 59)',
      sidebarPrimary: 'rgb(147, 51, 234)',
      sidebarPrimaryForeground: 'rgb(255, 255, 255)',
      sidebarAccent: 'rgba(147, 51, 234, 0.1)',
      sidebarAccentForeground: 'rgb(147, 51, 234)',
      sidebarBorder: 'rgba(147, 51, 234, 0.2)',
      sidebarRing: 'rgb(147, 51, 234)'
    },
    fonts: {
      sans: "'Nunito Sans', system-ui, sans-serif",
      mono: "'Source Code Pro', ui-monospace, monospace",
      googleImport: 'Nunito+Sans:wght@400;500;600;700&family=Source+Code+Pro:wght@400;500',
    },
    effects: {
      radius: '0.75rem',
      shadow: '0 4px 6px -1px rgba(147, 51, 234, 0.1), 0 2px 4px -1px rgba(147, 51, 234, 0.06)',
      shadowMd: '0 10px 15px -3px rgba(147, 51, 234, 0.1), 0 4px 6px -2px rgba(147, 51, 234, 0.05)',
      blur: 'blur(8px)',
    }
  },
  {
    id: 'sunset-orange',
    name: 'Sunset Orange',
    description: 'Bold dark theme with warm orange accents',
    author: 'Eight.ly',
    category: 'dark',
    preview: '/themes/sunset-orange.png',
    colors: {
      background: '#0f0f0f',
      foreground: '#e0e0e0',
      card: '#1a1a1a',
      cardForeground: '#e0e0e0',
      popover: '#1a1a1a',
      popoverForeground: '#e0e0e0',
      primary: '#ff8c1a',
      primaryForeground: '#ffffff',
      secondary: '#3a3a3a',
      secondaryForeground: '#e0e0e0',
      muted: '#3a3a3a',
      mutedForeground: '#a0a0a0',
      accent: '#ff8c1a',
      accentForeground: '#ffffff',
      destructive: '#ef4444',
      destructiveForeground: '#ffffff',
      border: '#3a3a3a',
      input: '#3a3a3a',
      ring: '#ff8c1a',
      success: '#4ade80',
      warning: '#fbbf24',
      info: '#60a5fa',
      containerRunning: '#4ade80',
      containerStopped: '#ef4444',
      containerPaused: '#fbbf24',
      chart1: '#ff8c1a',
      chart2: '#4ade80',
      chart3: '#60a5fa',
      chart4: '#a78bfa',
      chart5: '#f472b6',
    },
    fonts: {
      sans: "'Rubik', system-ui, sans-serif",
      mono: "'JetBrains Mono', ui-monospace, monospace",
      googleImport: 'Rubik:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500',
    },
    effects: {
      radius: '0.5rem',
    }
  },
  {
    id: 'high-contrast',
    name: 'High Contrast',
    description: 'Maximum readability with strong contrast for accessibility',
    author: 'Eight.ly',
    category: 'high-contrast',
    preview: '/themes/high-contrast.png',
    colors: {
      background: '#000000',
      foreground: '#ffffff',
      card: '#0a0a0a',
      cardForeground: '#ffffff',
      popover: '#0a0a0a',
      popoverForeground: '#ffffff',
      primary: '#00ff00',
      primaryForeground: '#000000',
      secondary: '#1a1a1a',
      secondaryForeground: '#ffffff',
      muted: '#262626',
      mutedForeground: '#ffffff',
      accent: '#00ffff',
      accentForeground: '#000000',
      destructive: '#ff0000',
      destructiveForeground: '#ffffff',
      border: '#ffffff',
      input: '#1a1a1a',
      ring: '#00ff00',
      success: '#00ff00',
      warning: '#ffff00',
      info: '#00ffff',
      containerRunning: '#00ff00',
      containerStopped: '#ff0000',
      containerPaused: '#ffff00',
      chart1: '#00ff00',
      chart2: '#00ffff',
      chart3: '#ff00ff',
      chart4: '#ffff00',
      chart5: '#ffffff',
    },
    fonts: {
      sans: "'Atkinson Hyperlegible', system-ui, sans-serif",
      mono: "'JetBrains Mono', ui-monospace, monospace",
      googleImport: 'Atkinson+Hyperlegible:wght@400;700&family=JetBrains+Mono:wght@400;500',
    },
    effects: {
      radius: '0.25rem',
    }
  },
  {
    id: 'minimal-clean',
    name: 'Minimal Clean (Improved)',
    description: 'Clean design with improved contrast for better readability',
    author: 'Eight.ly',
    category: 'dark',
    preview: '/themes/minimal-clean.png',
    colors: {
      background: '#0a0a0a',
      foreground: '#fafafa', // Increased contrast
      card: '#141414',
      cardForeground: '#fafafa',
      popover: '#141414',
      popoverForeground: '#fafafa',
      primary: '#ffffff',
      primaryForeground: '#0a0a0a',
      secondary: '#262626',
      secondaryForeground: '#fafafa',
      muted: '#262626',
      mutedForeground: '#a3a3a3', // Better contrast than before
      accent: '#525252',
      accentForeground: '#fafafa',
      destructive: '#dc2626',
      destructiveForeground: '#fafafa',
      border: '#262626',
      input: '#262626',
      ring: '#525252',
      success: '#16a34a',
      warning: '#ca8a04',
      info: '#0284c7',
      containerRunning: '#16a34a',
      containerStopped: '#dc2626',
      containerPaused: '#ca8a04',
      chart1: '#ffffff',
      chart2: '#a3a3a3',
      chart3: '#737373',
      chart4: '#525252',
      chart5: '#404040',
    },
    fonts: {
      sans: "'Inter', system-ui, sans-serif",
      mono: "'Fira Code', ui-monospace, monospace",
      googleImport: 'Inter:wght@400;500;600;700&family=Fira+Code:wght@400;500',
    },
    effects: {
      radius: '0.375rem',
    }
  },
  {
    id: 'cyberpunk',
    name: 'Cyberpunk 2077',
    description: 'Neon-soaked theme inspired by Night City',
    author: 'Community',
    category: 'dark',
    isPremium: true,
    preview: '/themes/cyberpunk.png',
    colors: {
      background: '#0a0a0a',
      foreground: '#fcee09',
      card: '#1a0f1f',
      cardForeground: '#fcee09',
      popover: '#1a0f1f',
      popoverForeground: '#fcee09',
      primary: '#fcee09',
      primaryForeground: '#0a0a0a',
      secondary: '#00ffff',
      secondaryForeground: '#0a0a0a',
      muted: '#2a1f3f',
      mutedForeground: '#a0a0a0',
      accent: '#ff00ff',
      accentForeground: '#0a0a0a',
      destructive: '#ff0040',
      destructiveForeground: '#ffffff',
      border: '#fcee09',
      input: '#1a0f1f',
      ring: '#fcee09',
      success: '#00ff88',
      warning: '#ffaa00',
      info: '#00ffff',
      containerRunning: '#00ff88',
      containerStopped: '#ff0040',
      containerPaused: '#ffaa00',
      chart1: '#fcee09',
      chart2: '#00ffff',
      chart3: '#ff00ff',
      chart4: '#00ff88',
      chart5: '#ff0040',
    },
    fonts: {
      sans: "'Orbitron', system-ui, sans-serif",
      mono: "'Share Tech Mono', ui-monospace, monospace",
      googleImport: 'Orbitron:wght@400;500;600;700&family=Share+Tech+Mono',
    },
    effects: {
      radius: '0rem',
      shadow: '0 0 20px rgba(252, 238, 9, 0.5)',
      shadowMd: '0 0 40px rgba(252, 238, 9, 0.5)',
    }
  },
  {
    id: 'nord',
    name: 'Nord',
    description: 'Arctic, north-bluish color palette',
    author: 'Community',
    category: 'dark',
    preview: '/themes/nord.png',
    colors: {
      background: '#2e3440',
      foreground: '#eceff4',
      card: '#3b4252',
      cardForeground: '#eceff4',
      popover: '#3b4252',
      popoverForeground: '#eceff4',
      primary: '#88c0d0',
      primaryForeground: '#2e3440',
      secondary: '#4c566a',
      secondaryForeground: '#eceff4',
      muted: '#4c566a',
      mutedForeground: '#d8dee9',
      accent: '#5e81ac',
      accentForeground: '#eceff4',
      destructive: '#bf616a',
      destructiveForeground: '#eceff4',
      border: '#4c566a',
      input: '#434c5e',
      ring: '#88c0d0',
      success: '#a3be8c',
      warning: '#ebcb8b',
      info: '#81a1c1',
      containerRunning: '#a3be8c',
      containerStopped: '#bf616a',
      containerPaused: '#ebcb8b',
      chart1: '#88c0d0',
      chart2: '#81a1c1',
      chart3: '#5e81ac',
      chart4: '#b48ead',
      chart5: '#a3be8c',
    },
    fonts: {
      sans: "'Nunito', system-ui, sans-serif",
      mono: "'Fira Code', ui-monospace, monospace",
      googleImport: 'Nunito:wght@400;500;600;700&family=Fira+Code:wght@400;500',
    },
    effects: {
      radius: '0.5rem',
    }
  },
  {
    id: 'dracula',
    name: 'Dracula',
    description: 'Dark theme for developers who prefer night coding',
    author: 'Community',
    category: 'dark',
    preview: '/themes/dracula.png',
    colors: {
      background: '#282a36',
      foreground: '#f8f8f2',
      card: '#44475a',
      cardForeground: '#f8f8f2',
      popover: '#44475a',
      popoverForeground: '#f8f8f2',
      primary: '#bd93f9',
      primaryForeground: '#282a36',
      secondary: '#6272a4',
      secondaryForeground: '#f8f8f2',
      muted: '#6272a4',
      mutedForeground: '#f8f8f2',
      accent: '#ff79c6',
      accentForeground: '#282a36',
      destructive: '#ff5555',
      destructiveForeground: '#f8f8f2',
      border: '#6272a4',
      input: '#44475a',
      ring: '#bd93f9',
      success: '#50fa7b',
      warning: '#f1fa8c',
      info: '#8be9fd',
      containerRunning: '#50fa7b',
      containerStopped: '#ff5555',
      containerPaused: '#f1fa8c',
      chart1: '#bd93f9',
      chart2: '#ff79c6',
      chart3: '#8be9fd',
      chart4: '#50fa7b',
      chart5: '#f1fa8c',
    },
    fonts: {
      sans: "'Fira Sans', system-ui, sans-serif",
      mono: "'Fira Code', ui-monospace, monospace",
      googleImport: 'Fira+Sans:wght@400;500;600;700&family=Fira+Code:wght@400;500',
    },
    effects: {
      radius: '0.5rem',
    }
  }
]

export function applyTheme(theme: Theme) {
  const root = document.documentElement
  
  // Apply color variables
  Object.entries(theme.colors).forEach(([key, value]) => {
    const cssVarName = `--${key.replace(/([A-Z])/g, '-$1').toLowerCase()}`
    root.style.setProperty(cssVarName, value)
  })
  
  // Apply legacy color variables for backward compatibility
  const legacyMappings: Record<string, string> = {
    background: 'color-background',
    foreground: 'color-text',
    primary: 'color-primary',
    primaryForeground: 'color-primaryHover',
    secondary: 'color-secondary',
    card: 'color-surface',
    cardForeground: 'color-surfaceHover',
    mutedForeground: 'color-textMuted',
    border: 'color-border',
    success: 'color-success',
    // Sidebar mappings for shadcn/ui compatibility
    sidebar: 'sidebar-background',
    sidebarForeground: 'sidebar-foreground',
    sidebarPrimary: 'sidebar-primary',
    sidebarPrimaryForeground: 'sidebar-primary-foreground',
    sidebarAccent: 'sidebar-accent',
    sidebarAccentForeground: 'sidebar-accent-foreground',
    sidebarBorder: 'sidebar-border',
    sidebarRing: 'sidebar-ring',
    warning: 'color-warning',
    destructive: 'color-error',
  }
  
  Object.entries(legacyMappings).forEach(([newKey, legacyKey]) => {
    if (theme.colors[newKey as keyof typeof theme.colors]) {
      root.style.setProperty(`--${legacyKey}`, theme.colors[newKey as keyof typeof theme.colors] ?? null)
    }
  })
  
  // Apply font variables and load Google Fonts
  if (theme.fonts) {
    root.style.setProperty('--font-sans', theme.fonts.sans)
    if (theme.fonts.mono) {
      root.style.setProperty('--font-mono', theme.fonts.mono)
    }
    if (theme.fonts.fontFeatureSettings) {
      root.style.setProperty('font-feature-settings', theme.fonts.fontFeatureSettings)
    } else {
      root.style.removeProperty('font-feature-settings')
    }
    if (theme.fonts.googleImport) {
      const existingLink = document.getElementById('theme-google-fonts')
      const href = `https://fonts.googleapis.com/css2?family=${theme.fonts.googleImport}&display=swap`
      if (existingLink instanceof HTMLLinkElement) {
        existingLink.href = href
      } else {
        const link = document.createElement('link')
        link.id = 'theme-google-fonts'
        link.rel = 'stylesheet'
        link.href = href
        document.head.appendChild(link)
      }
    }
  }

  // Apply effect variables
  if (theme.effects) {
    Object.entries(theme.effects).forEach(([key, value]) => {
      const cssVarName = `--${key.replace(/([A-Z])/g, '-$1').toLowerCase()}`
      root.style.setProperty(cssVarName, value)
    })
    
    // Apply legacy effect variables
    if (theme.effects.radius) {
      root.style.setProperty('--effect-borderRadius', theme.effects.radius)
    }
    if (theme.effects.shadow) {
      root.style.setProperty('--effect-shadow', theme.effects.shadow)
    }
  }
  
  // Store theme preference
  localStorage.setItem('eightly-theme', theme.id)
  
  // Add theme class to body
  document.body.className = `theme-${theme.id}`

  // Toggle Tailwind dark mode class on <html> so dark: variants activate
  if (theme.category === 'dark' || theme.category === 'high-contrast') {
    document.documentElement.classList.add('dark')
  } else {
    document.documentElement.classList.remove('dark')
  }
  
  // Apply background directly to body (especially important for gradients)
  document.body.style.background = theme.colors.background
}

export function getStoredTheme(): Theme | null {
  const themeId = localStorage.getItem('eightly-theme')
  if (!themeId) return null
  return themes.find(t => t.id === themeId) || null
}

export function getThemeById(id: string): Theme | undefined {
  return themes.find(t => t.id === id)
}