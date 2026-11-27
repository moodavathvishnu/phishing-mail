/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        cyber: {
          dark: '#0a0f1d',
          card: '#111827',
          panel: '#1e293b',
          border: '#334155',
          accent: '#38bdf8',
          phish: '#ef4444',
          suspicious: '#f59e0b',
          safe: '#10b981',
          neon: '#06b6d4'
        }
      },
      animation: {
        'pulse-glow': 'pulseGlow 2s infinite',
        'flow-line': 'flowLine 1.5s infinite linear',
      },
      keyframes: {
        pulseGlow: {
          '0%, 100%': { opacity: '1', filter: 'drop-shadow(0 0 8px rgba(56, 189, 248, 0.6))' },
          '50%': { opacity: '0.6', filter: 'drop-shadow(0 0 2px rgba(56, 189, 248, 0.2))' },
        },
        flowLine: {
          '0%': { strokeDashoffset: '24' },
          '100%': { strokeDashoffset: '0' },
        }
      }
    },
  },
  plugins: [],
}
