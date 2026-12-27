/** @type {import('tailwindcss').Config} */
export default {
  darkMode: ['class'],
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        lynx: {
          bg: '#080B14',
          surface: '#0D1220',
          card: '#111827',
          border: '#1E293B',
          cyan: '#22D3EE',
          violet: '#8B5CF6',
          success: '#22C55E',
          warning: '#F59E0B',
          critical: '#EF4444',
          text: '#F8FAFC',
          muted: '#94A3B8',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'Segoe UI', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'ui-monospace', 'monospace'],
      },
      boxShadow: {
        'lynx-glow': '0 0 24px rgba(34, 211, 238, 0.14)',
        'violet-glow': '0 0 24px rgba(139, 92, 246, 0.14)',
      },
      backgroundImage: {
        'lynx-grid':
          'linear-gradient(to right, rgba(148,163,184,0.04) 1px, transparent 1px), linear-gradient(to bottom, rgba(148,163,184,0.04) 1px, transparent 1px)',
      },
    },
  },
  plugins: [],
};
