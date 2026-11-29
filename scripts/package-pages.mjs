// Generates a zip archive containing _worker.js, _routes.json, and index.html for Cloudflare Pages "Direct Upload".
// Pure Node.js implementation using src/zip.js (no external zip/python3 binary required).
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { execSync } from 'node:child_process';
import { buildZipArchive } from '../src/zip.js';

// Ensure _worker.js, _routes.json and public/ assets are built first
execSync('node scripts/build.mjs', { stdio: 'inherit' });

if (!existsSync('_worker.js') || !existsSync('_routes.json') || !existsSync('index.html')) {
  console.error('Error: build artifacts missing!');
  process.exit(1);
}

const zipFile = 'beijihu-pages.zip';
const archive = buildZipArchive([
  { name: '_worker.js', data: readFileSync('_worker.js') },
  { name: '_routes.json', data: readFileSync('_routes.json') },
  { name: 'index.html', data: readFileSync('index.html') },
]);

writeFileSync(zipFile, archive);
console.log(`✅ Successfully generated Cloudflare Pages deployment archive: ${zipFile} (${archive.length} bytes)`);
