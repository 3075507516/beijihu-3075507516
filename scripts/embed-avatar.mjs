import { readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const imagePath = resolve(here, '../assets/fox-avatar.jpeg');
const outputPath = resolve(here, '../src/avatar.js');
const base64 = (await readFile(imagePath)).toString('base64');
await writeFile(outputPath, `// Generated from assets/fox-avatar.jpeg by scripts/embed-avatar.mjs.\nexport const FOX_AVATAR = 'data:image/jpeg;base64,${base64}';\n`);
console.log('Embedded fox avatar into src/avatar.js');
