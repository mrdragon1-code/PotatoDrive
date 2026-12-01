// Builds the server program for every system a release covers, and the list
// of their SHA-256 sums.
//
//   node scripts/release.mjs [version]      (default: what git describe says)
//
// The output goes to dist/. The builds are reproducible: the same commit and
// the same Go give the same bytes, so anyone can rebuild a release and compare
// the sums. That is why there are no time stamps or build IDs in them, and why
// the interface is built first, once, into the folder the program embeds.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = join(dirname(fileURLToPath(import.meta.url)), '..');
const out = join(repo, 'dist');

export const TARGETS = [
  ['linux', 'amd64'],
  ['linux', 'arm64'],
  ['windows', 'amd64'],
  ['windows', 'arm64'],
];

function run(command, args, options = {}) {
  // npm is a .cmd script on Windows, which only a shell can start.
  const shell = process.platform === 'win32' && command === 'npm';
  const r = shell
    ? spawnSync([command, ...args].join(' '), { stdio: ['ignore', 'pipe', 'inherit'], shell: true, encoding: 'utf8', ...options })
    : spawnSync(command, args, { stdio: ['ignore', 'pipe', 'inherit'], encoding: 'utf8', ...options });
  if (r.status !== 0) {
    console.error(`${command} ${args.join(' ')} failed (${r.status})`);
    process.exit(1);
  }
  return (r.stdout ?? '').trim();
}

/** A version is what goes into `potatod version` and into the file names. */
export function checkVersion(v) {
  if (!/^v?\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(v) && !/^v?\d+\.\d+\.\d+-\d+-g[0-9a-f]+(-dirty)?$/.test(v) && !/^[0-9a-f]{7,40}(-dirty)?$/.test(v)) {
    throw new Error(`"${v}" is not a version such as 1.2.0 or v1.2.0-rc.1`);
  }
  return v.replace(/^v/, '');
}

export const fileName = (version, os, arch) => `potatod_${version}_${os}_${arch}${os === 'windows' ? '.exe' : ''}`;

function main() {
  const asked = process.argv[2] ?? run('git', ['describe', '--tags', '--always', '--dirty'], { cwd: repo });
  const version = checkVersion(asked);

  run('npm', ['run', 'build'], { cwd: join(repo, 'web'), stdio: ['ignore', 'inherit', 'inherit'] });

  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  const sums = [];
  for (const [os, arch] of TARGETS) {
    const name = fileName(version, os, arch);
    run(
      'go',
      ['build', '-trimpath', '-buildvcs=false', '-ldflags', `-s -w -buildid= -X main.version=${version}`, '-o', join(out, name), './cmd/potatod'],
      { cwd: repo, env: { ...process.env, CGO_ENABLED: '0', GOOS: os, GOARCH: arch, GOFLAGS: '-mod=readonly' } },
    );
    const sum = createHash('sha256').update(readFileSync(join(out, name))).digest('hex');
    sums.push(`${sum}  ${name}`);
    console.log(`${sum}  ${name}`);
  }
  writeFileSync(join(out, 'SHA256SUMS'), sums.join('\n') + '\n');
  console.log(`\n${readdirSync(out).length} files in ${out}`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
