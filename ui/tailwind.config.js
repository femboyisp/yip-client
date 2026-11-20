/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{html,js,svelte,ts}'],
  theme: {
    extend: {
      colors: {
        oled: '#000000',
        card: '#060606',
        cardBorder: '#141414',
        neonOrange: '#ff6600',
        neonOrangeGlow: '#ff7b1a',
        optimalGreen: '#00ff88',
      },
      fontFamily: {
        sans: ['Inter', '-apple-system', 'BlinkMacSystemFont', '"Segoe UI"', 'Roboto', 'Helvetica', 'Arial', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'Monaco', 'Consolas', 'monospace'],
      },
      boxShadow: {
        'glow-orange': '0 0 16px rgba(255, 102, 0, 0.35)',
        'glow-orange-lg': '0 0 24px rgba(255, 102, 0, 0.5)',
        'glow-green': '0 0 12px rgba(0, 255, 136, 0.35)',
      }
    },
  },
  plugins: [],
}
