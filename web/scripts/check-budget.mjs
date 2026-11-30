// Fails the build when the interface grows past its budget. Sizes are what
// travels over the network: gzip, since a browser asks for it.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, dirname, extname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

const BUDGET = { '.js': 70 * 1024, '.css': 12 * 1024 };
const LAZY_JS = 20 * 1024; // each chunk loaded on demand
const dist = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'internal', 'webui', 'dist');
const assets = join(dist, 'assets');

const index = readFileSync(join(dist, 'index.html'), 'utf8');
const sizes = readdirSync(assets).map((name) => ({
  name,
  ext: extname(name),
  gz: gzipSync(readFileSync(join(assets, name)), { level: 9 }).length,
  raw: statSync(join(assets, name)).size,
  initial: index.includes(`assets/${name}`),
}));

const total = { '.js': 0, '.css': 0 };
let failed = false;
for (const f of sizes) {
  console.log(`${f.initial ? 'initial' : 'lazy   '}  ${(f.gz / 1024).toFixed(1).padStart(6)} KB gzip  ${f.name}`);
  if (f.initial && f.ext in total) total[f.ext] += f.gz;
  if (!f.initial && f.ext === '.js' && f.gz > LAZY_JS) {
    console.error(`  over the ${LAZY_JS / 1024} KB budget for a lazy chunk`);
    failed = true;
  }
}
for (const [ext, limit] of Object.entries(BUDGET)) {
  const ok = total[ext] <= limit;
  console.log(`initial ${ext}: ${(total[ext] / 1024).toFixed(1)} KB of ${limit / 1024} KB ${ok ? 'ok' : 'OVER BUDGET'}`);
  if (!ok) failed = true;
}
process.exit(failed ? 1 : 0);
