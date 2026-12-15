/** Tailwind config for Vektore. Built by scripts/build_css.py with the standalone CLI. */
module.exports = {
  content: [
    "./src/vektore/web/templates/**/*.html",
    "./src/vektore/web/static/*.js",
  ],
  theme: {
    extend: {
      colors: {
        brand: {
          DEFAULT: "#22d3ee", // cyan-400
          dark: "#0e7490",
        },
      },
    },
  },
  plugins: [],
};
