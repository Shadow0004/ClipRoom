// Regenerates src-tauri/web/guest.html (the page the host serves to phone browsers) from the readable
// template plus src/sha256.ts. Run after editing either:  npm run build:guest
import { build } from 'esbuild';
import { readFileSync, writeFileSync } from 'node:fs';
const out = await build({ entryPoints: ['src/sha256.ts'], bundle: true, format: 'iife', globalName: 'SHA', minify: true, write: false });
const tpl = readFileSync('src-tauri/web/guest.template.html', 'utf8');
if (!tpl.includes('/*SHA256_JS*/')) throw new Error('placeholder missing in template');
writeFileSync('src-tauri/web/guest.html', tpl.replace('/*SHA256_JS*/', () => out.outputFiles[0].text.trim()));
console.log('wrote src-tauri/web/guest.html');
