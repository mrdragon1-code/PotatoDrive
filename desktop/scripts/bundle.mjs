// Builds the installer: the web interface the server shows, the server program,
// the server picker, the app, and the installer around them.
//
//   npm run bundle
//
// The server program goes into the installer next to the app, which is where
// the app looks for it to run a server on this computer.
import { spawnSync } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const desktop = join(dirname(fileURLToPath(import.meta.url)), '..');
const repo = join(desktop, '..');
const windows = process.platform === 'win32';

if (!windows) {
  console.error('The installer is built on Windows for now.');
  process.exit(1);
}

// Tauri needs the Microsoft toolchain; the GNU one cannot link it.
const env = { ...process.env, RUSTUP_TOOLCHAIN: process.env.RUSTUP_TOOLCHAIN ?? 'stable-x86_64-pc-windows-msvc' };

function run(command, args, options = {}) {
  // npm and npx are .cmd scripts on Windows, which only a shell can start.
  const shell = command === 'npm' || command === 'npx';
  const result = shell
    ? spawnSync([command, ...args].join(' '), { stdio: 'inherit', shell: true, env, ...options })
    : spawnSync(command, args, { stdio: 'inherit', env, ...options });
  if (result.status !== 0) {
    console.error(`${command} ${args.join(' ')} failed (${result.status})`);
    process.exit(1);
  }
}

run('npm', ['--prefix', join(repo, 'web'), 'run', 'build']);
const binaries = join(desktop, 'src-tauri', 'binaries');
mkdirSync(binaries, { recursive: true });
run('go', ['build', '-trimpath', '-ldflags', '-s -w', '-o', join(binaries, 'potatod.exe'), './cmd/potatod'], {
  cwd: repo,
  env: { ...env, CGO_ENABLED: '0' },
});
run('npx', ['tauri', 'build', '--config', 'src-tauri/tauri.bundle.conf.json'], { cwd: desktop });
