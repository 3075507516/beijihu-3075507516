// Generates a zip archive containing _worker.js for Cloudflare Pages "Direct Upload".
// Pure Node.js script using the built-in zlib / standard packaging tools.
import { existsSync } from 'node:fs';
import { execSync } from 'node:child_process';

// Ensure _worker.js is built first
execSync('node scripts/build.mjs', { stdio: 'inherit' });

if (!existsSync('_worker.js')) {
  console.error('Error: _worker.js not found!');
  process.exit(1);
}

const zipFile = 'beijihu-pages.zip';

// Use zip command if available, otherwise python zipfile fallback
try {
  execSync(`zip -q -9 ${zipFile} _worker.js`, { stdio: 'inherit' });
} catch {
  execSync(
    `python3 -c "import zipfile; z=zipfile.ZipFile('${zipFile}', 'w', zipfile.ZIP_DEFLATED); z.write('_worker.js'); z.close()"`,
    { stdio: 'inherit' },
  );
}

console.log(`✅ Successfully generated Cloudflare Pages deployment archive: ${zipFile}`);
