// Rebuilds app/static/tailwind.css from the classes used in the UI, and records a
// fingerprint of the UI sources so the test suite can tell when a rebuild was forgotten.
//
//   npm ci            (once, installs the pinned Tailwind version)
//   npm run build:css (after changing classes in app/static/index.html or app.js)
const { execFileSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const config = require(path.join(root, 'tailwind.config.js'));
const out = path.join(root, 'app', 'static', 'tailwind.css');
const version = require(path.join(root, 'node_modules', 'tailwindcss', 'package.json')).version;

execFileSync(process.execPath, [
  path.join(root, 'node_modules', 'tailwindcss', 'lib', 'cli.js'),
  '-c', path.join(root, 'tailwind.config.js'),
  '-i', path.join(__dirname, 'input.css'),
  '-o', out, '--minify',
], { cwd: root, stdio: 'inherit' });

// Fingerprint: sha256 over the content files, line endings normalised so Windows and
// Linux checkouts agree. test_performance_fixes.py recomputes this.
const hash = crypto.createHash('sha256');
for (const rel of config.content) {
  hash.update(fs.readFileSync(path.join(root, rel), 'utf8').replace(/\r\n/g, '\n'));
}
const header = `/* tailwindcss ${version} | built by "npm run build:css" - do not edit | sources ${hash.digest('hex')} */\n`;
fs.writeFileSync(out, header + fs.readFileSync(out, 'utf8').replace(/\r\n/g, '\n'));
console.log(`Wrote ${path.relative(root, out)} (${fs.statSync(out).size} bytes, tailwindcss ${version})`);
