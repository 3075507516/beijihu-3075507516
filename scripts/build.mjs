// Bundles src/index.js into single-file outputs so the project can be deployed
// by simply uploading one file:
//   - _worker.js        -> Cloudflare Pages (advanced mode) / dashboard upload
//   - dist/worker.js    -> Cloudflare Workers dashboard upload
import { build } from 'esbuild';
import { mkdir, writeFile } from 'node:fs/promises';

await import('./embed-avatar.mjs');

await mkdir('dist', { recursive: true });
await mkdir('public', { recursive: true });

const pagesRoutes = JSON.stringify({ version: 1, include: ['/*'], exclude: [] }, null, 2) + '\n';
await writeFile('_routes.json', pagesRoutes);
await writeFile('public/_routes.json', pagesRoutes);

const common = {
  entryPoints: ['src/index.js'],
  bundle: true,
  format: 'esm',
  target: 'es2022',
  platform: 'neutral',
  // cloudflare:sockets is provided by the runtime; keep it external.
  external: ['cloudflare:sockets'],
  legalComments: 'none',
};

await build({ ...common, outfile: '_worker.js' });
await build({ ...common, outfile: 'public/_worker.js' });
await build({ ...common, outfile: 'dist/worker.js' });

console.log('Built _worker.js, public/_worker.js, _routes.json and dist/worker.js');
