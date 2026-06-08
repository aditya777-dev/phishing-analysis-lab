/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ["./src/**/*.{js,jsx,ts,tsx}"],
  safelist: [
    'bg-red-700', 'text-red-100',
    'bg-orange-600', 'text-orange-100',
    'bg-yellow-600', 'text-yellow-100',
    'bg-purple-700', 'text-purple-100',
    'bg-pink-700', 'text-pink-100',
    'bg-gray-600', 'text-gray-100',
  ],
  theme: { extend: {} },
  plugins: [],
}
