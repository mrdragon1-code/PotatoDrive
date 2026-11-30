// Starts a real PotatoDrive server for the browser tests: builds the interface
// and the program, fills a fresh data folder with a few users, shares and
// files through the command line, then serves it until the test run ends.
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';

const web = join(dirname(fileURLToPath(import.meta.url)), '..');
const repo = join(web, '..');
const port = process.env.PD_E2E_PORT ?? '18444';
const PASSWORD = 'correct horse battery staple';

function run(cmd, args, opts = {}) {
  // npm is a .cmd script on Windows, which only a shell can start.
  const shell = process.platform === 'win32' && cmd === 'npm';
  const r = shell
    ? spawnSync(`npm ${args.join(' ')}`, { stdio: ['pipe', 'inherit', 'inherit'], shell: true, ...opts })
    : spawnSync(cmd, args, { stdio: ['pipe', 'inherit', 'inherit'], ...opts });
  if (r.status !== 0) {
    console.error(`${cmd} ${args.join(' ')} failed (${r.status})`);
    process.exit(1);
  }
}

run('npm', ['run', 'build'], { cwd: web });

// A fixed folder, so the tests know where shares can be published from.
const root = join(web, 'e2e', '.data');
rmSync(root, { recursive: true, force: true });
mkdirSync(root, { recursive: true });
const exe = join(root, process.platform === 'win32' ? 'potatod.exe' : 'potatod');
run('go', ['build', '-o', exe, './cmd/potatod'], { cwd: repo, env: { ...process.env, CGO_ENABLED: '0' } });

const data = join(root, 'data');
const shares = join(root, 'shares');
const put = (share, rel, bytes) => {
  const file = join(shares, share, ...rel.split('/'));
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, randomBytes(bytes));
};
for (const [share, rel, bytes] of [
  ['docs', 'readme.txt', 120],
  ['docs', 'reports/q3-report.pdf', 2_400_000],
  ['docs', 'reports/budget-2026.xlsx', 184_000],
  ['docs', 'reports/archive/old.txt', 50],
  ['docs', 'contract-signed.pdf', 1_100_000],
  ['docs', 'inbox/.keep', 1],
  ['photos', 'wedding/IMG_0001.jpg', 6_000_000],
  ['photos', 'wedding/IMG_0002.jpg', 5_500_000],
  ['shared-by-nobody', 'secret.txt', 10],
]) put(share, rel, bytes);

const cli = (args, input = '') => run(exe, [...args, '-data', data], { input, stdio: ['pipe', 'ignore', 'inherit'] });
const user = (name, admin = false) => cli(['useradd', '-name', name, ...(admin ? ['-admin'] : [])], PASSWORD + '\n');

user('marta', true);
user('luca');
// The two browser projects run the same tests against one server, so each
// gets its own people to change.
for (const p of ['desktop', 'phone']) {
  for (const role of ['pw', 'totp', 'key', 'passkey', 'member', 'member2', 'off']) user(`${role}-${p}`);
  mkdirSync(join(shares, `extra-${p}`), { recursive: true });
  mkdirSync(join(shares, `second-${p}`), { recursive: true });
}

for (const name of ['docs', 'photos', 'shared-by-nobody']) cli(['shareadd', '-name', name, '-path', join(shares, name)]);
cli(['grant', '-share', 'docs', '-user', 'marta', '-level', 'admin']);
cli(['grant', '-share', 'photos', '-user', 'marta', '-level', 'admin']);
cli(['grant', '-share', 'docs', '-user', 'luca', '-level', 'write']);
cli(['grant', '-share', 'photos', '-user', 'luca', '-level', 'read']);

const server = spawn(
  exe,
  ['serve', '-data', data, '-listen', `127.0.0.1:${port}`, '-sftp-listen=', '-domain', 'localhost', '-share-root', shares],
  { stdio: 'inherit' },
);

const stop = () => {
  server.kill();
  try {
    rmSync(root, { recursive: true, force: true });
  } catch {
    // the exe may still be closing; the next run clears the folder first
  }
  process.exit(0);
};
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
server.on('exit', (code) => process.exit(code ?? 0));
