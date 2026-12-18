/** Tailwind is compiled ahead of time into app/static/tailwind.css (see tailwind/build.js).
 *  Every file that contains Tailwind class names must be listed here, or its classes
 *  will be missing from the stylesheet. */
module.exports = {
  content: ['./app/static/index.html', './app/static/app.js'],
  theme: { extend: {} },
  plugins: [],
};
