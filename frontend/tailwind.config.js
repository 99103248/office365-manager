import plugin from 'tailwindcss/plugin.js'

// RGB channels preserve Tailwind opacity modifiers for light and dark themes.
const palette = {
  slate: [
    'f8fafc f1f5f9 e2e8f0 cbd5e1 5f6e84 53647d 45536b 334155 1e293b 0f172a 020617',
    '0b0f17 171e2e 263045 384561 8698b2 a1b1c8 b8c4d9 d5deed eaf0fa f5f8ff ffffff',
  ],
  blue: [
    'eff6ff dbeafe bfdbfe 93c5fd 60a5fa 3b82f6 315de6 244ac6 1e40af 1e3a8a 172554',
    '131e36 1a2a4a 243b67 2f5494 3b6fd4 3b82f6 5294ff 6ca8ff 93c5fd bfdbfe e6f0ff',
  ],
  emerald: [
    'ecfdf5 d1fae5 a7f3d0 6ee7b7 34d399 10b981 057953 046549 065f46 064e3b 022c22',
    '0e2420 14332c 1d4d42 296d5c 399e82 34d399 4ee3ae 74ecc2 a2f3d6 c9f8e7 e6fcf4',
  ],
  amber: [
    'fffbeb fef3c7 fde68a fcd34d fbbf24 f59e0b d97706 b45309 92400e 78350f 451a03',
    '2b2113 3b2c17 57401d 7c5a27 b88332 f59e0b f7b23b f9c96d fce0a2 fdeec6 fff6e0',
  ],
  rose: [
    'fff1f2 ffe4e6 fecdd3 fda4af fb7185 f43f5e e11d48 be123c 9f1239 881337 4c0519',
    '2f151b 401b24 5e2634 863348 c24868 f43f5e f66680 f890a4 fbb8c5 fdcfd8 fee7ec',
  ],
  indigo: [
    'eef2ff e0e7ff c7d2fe a5b4fc 818cf8 6366f1 4f46e5 4338ca 3730a3 312e81 1e1b4b',
    '171a36 20254d 2d356b 3e4ab0 6366f1 818cf8 93a0ff aeb8ff c7d2fe e0e7ff eef2ff',
  ],
  sky: [
    'f0f9ff e0f2fe bae6fd 7dd3fc 38bdf8 0ea5e9 0284c7 0369a1 075985 0c4a6e 082f49',
    '0c2233 113149 184668 21618f 0ea5e9 38bdf8 5ccbff 87dcff bae6fd e0f2fe f0f9ff',
  ],
}

const shades = [50, 100, 200, 300, 400, 500, 600, 700, 800, 900, 950]
const ramp = (name) =>
  Object.fromEntries(shades.map((n) => [n, `rgb(var(--${name}-${n}) / <alpha-value>)`]))

const tokens = (mode) => {
  const props = {
    'color-scheme': mode ? 'dark' : 'light',
    '--surface-rgb': mode ? '19 24 36' : '255 255 255',
    '--canvas-rgb': mode ? '11 15 23' : '245 247 252',
    '--surface-2-rgb': mode ? '28 35 51' : '241 245 249',
    '--shadow-xs': mode ? '0 2px 6px rgba(0, 0, 0, 0.38)' : '0 1px 2px rgba(15, 23, 42, 0.04)',
    '--shadow-sm': mode
      ? '0 4px 10px rgba(0, 0, 0, 0.42), 0 0 0 1px rgba(255, 255, 255, 0.03)'
      : '0 1px 3px rgba(15, 23, 42, 0.06), 0 1px 2px rgba(15, 23, 42, 0.03)',
    '--shadow-md': mode
      ? '0 8px 22px rgba(0, 0, 0, 0.5), 0 0 0 1px rgba(255, 255, 255, 0.04)'
      : '0 4px 12px rgba(15, 23, 42, 0.08), 0 2px 4px rgba(15, 23, 42, 0.04)',
    '--shadow-lg': mode
      ? '0 14px 36px rgba(0, 0, 0, 0.58), 0 0 0 1px rgba(255, 255, 255, 0.04)'
      : '0 12px 32px rgba(15, 23, 42, 0.14), 0 4px 8px rgba(15, 23, 42, 0.06)',
  }
  for (const [color, variants] of Object.entries(palette)) {
    variants[mode].split(' ').forEach((hex, i) => {
      props[`--${color}-${shades[i]}`] = hex
        .match(/../g)
        .map((x) => parseInt(x, 16))
        .join(' ')
    })
  }
  return props
}

const colors = Object.fromEntries(Object.keys(palette).map((c) => [c, ramp(c)]))

export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      fontSize: {
        xs: ['0.78125rem', '1.15rem'],
        sm: ['0.875rem', '1.3rem'],
        base: ['0.9375rem', '1.425rem'],
        lg: ['1.0625rem', '1.5rem'],
        xl: ['1.1875rem', '1.6rem'],
        '2xl': ['1.375rem', '1.8rem'],
      },
      colors: {
        ...colors,
        primary: colors.blue,
        danger: colors.rose,
        success: colors.emerald,
        warning: colors.amber,
        neutral: colors.slate,
      },
      backgroundColor: {
        white: 'rgb(var(--surface-rgb) / <alpha-value>)',
        surface: 'rgb(var(--surface-rgb) / <alpha-value>)',
        'surface-2': 'rgb(var(--surface-2-rgb) / <alpha-value>)',
        canvas: 'rgb(var(--canvas-rgb) / <alpha-value>)',
      },
      boxShadow: {
        xs: 'var(--shadow-xs)',
        sm: 'var(--shadow-sm)',
        md: 'var(--shadow-md)',
        lg: 'var(--shadow-lg)',
      },
    },
  },
  plugins: [
    plugin(({ addBase }) =>
      addBase({
        ':root': tokens(0),
        ':root[data-theme="dark"]': tokens(1),
        '@media (prefers-color-scheme: dark)': { ':root:not([data-theme])': tokens(1) },
      }),
    ),
  ],
}
