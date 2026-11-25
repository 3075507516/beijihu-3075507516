// Generates a zip archive containing _worker.js and static fallback files for Cloudflare Pages "Direct Upload".
// Pure Node.js script using the built-in zlib / standard packaging tools.
import { existsSync } from 'node:fs';
import { execSync } from 'node:child_process';

// Ensure _worker.js and public assets are built first
execSync('node scripts/build.mjs', { stdio: 'inherit' });

if (!existsSync('_worker.js') || !existsSync('public/index.html')) {
  console.error('Error: build artifacts missing!');
  process.exit(1);
}

const zipFile = 'beijihu-pages.zip';

// Cloudflare Pages Direct Upload supports two structures:
// 1. Root-level _worker.js with optional index.html / assets.
// 2. A folder/zip containing _worker.js.
// Including both _worker.js and index.html guarantees Pages activates Functions
// without throwing static 404s when serving root.
try {
  execSync(`zip -q -9 ${zipFile} _worker.js _routes.json index.html`, { stdio: 'inherit' });
} catch {
  execSync(
    `python3 -c "import zipfile; z=zipfile.ZipFile('${zipFile}', 'w', zipfile.ZIP_DEFLATED); z.write('_worker.js'); z.write('_routes.json'); z.write('index.html'); z.close()"`,
    { stdio: 'inherit' },
  );
}

console.log(`✅ Successfully generated Cloudflare Pages deployment archive: ${zipFile}`);
