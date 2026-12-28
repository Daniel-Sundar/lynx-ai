/** @type {import('tailwindcss').Config} */
// One flat tone per colour. Mostly white, then red and green. Gold is only for "suspicious" and the current-page marker; ink, muted, line and mist only carry text and edges.
// Only these names exist, so a colour from outside the palette cannot slip in.
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    colors: {
      transparent: 'transparent',
      current: 'currentColor',
      white: '#FFFFFF',
      red: '#B3202A',
      green: '#0F6B3F',
      gold: '#E0A92E',
      ink: '#1F2421',
      muted: '#5B625D',
      line: '#DDDFDA',
      mist: '#F5F6F3',
    },
    extend: {
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'Segoe UI', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'ui-monospace', 'monospace'],
      },
    },
  },
  plugins: [],
};
