// What the desktop tests need: a real PotatoDrive server to talk to, and the
// desktop app itself, started so that Playwright can attach to its window.
import { type ChildProcess, spawn, spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { request } from 'node:https';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { type Browser, type Page, chromium } from '@playwright/test';

const web = join(dirname(fileURLToPath(import.meta.url)), '..');
const repo = join(web, '..');
export const PASSWORD = 'correct horse battery staple';

// PD_APP_EXE points the tests at an installed copy of the app instead of the
// one the build leaves in target/debug.
export const appExe = process.env.PD_APP_EXE ?? join(repo, 'desktop', 'src-tauri', 'target', 'debug', 'potatodrive-desktop.exe');
export const installedCopy = process.env.PD_APP_EXE !== undefined;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Ends a child process and waits until it is gone. Safe to call twice. */
async function end(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const gone = new Promise((r) => child.once('exit', r));
  child.kill();
  await gone;
}

/**
 * Puts the server program next to the app, where the app looks for it. An
 * installed copy brings its own, and that is the one worth testing.
 */
export function installServerBeside(serverExe: string): string | undefined {
  if (installedCopy) return undefined;
  const target = join(dirname(appExe), 'potatod.exe');
  copyFileSync(serverExe, target);
  return target;
}

/** Whether something accepts connections on the port, at this address. */
export function portOpen(port: number, host = '127.0.0.1'): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = connect({ port, host, timeout: 1500 });
    socket.once('connect', () => {
      socket.destroy();
      resolve(true);
    });
    socket.once('error', () => resolve(false));
    socket.once('timeout', () => {
      socket.destroy();
      resolve(false);
    });
  });
}

/** Waits until the condition holds, or says what it was waiting for. */
export async function until(what: string, condition: () => Promise<boolean>, ms = 20_000): Promise<void> {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await condition()) return;
    await sleep(200);
  }
  throw new Error(`Waited ${ms / 1000} s for ${what}`);
}

/** Removes a folder that a process that is still closing may hold for a moment. */
export function removeFolder(dir: string): void {
  rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
}

/** Builds the server program once per run. */
export function buildServer(into: string): string {
  const exe = join(into, process.platform === 'win32' ? 'potatod.exe' : 'potatod');
  const r = spawnSync('go', ['build', '-o', exe, './cmd/potatod'], { cwd: repo, env: { ...process.env, CGO_ENABLED: '0' }, stdio: 'inherit' });
  if (r.status !== 0) throw new Error('the server could not be built');
  return exe;
}

export interface Server {
  port: number;
  fingerprint: string;
  stop(): Promise<void>;
}

/** A server with its own fresh data folder, and so its own certificate. */
export async function startServer(exe: string, port: number): Promise<Server> {
  const dir = mkdtempSync(join(tmpdir(), 'pd-server-'));
  const data = join(dir, 'data');
  mkdirSync(data, { recursive: true });
  const added = spawnSync(exe, ['useradd', '-name', 'marta', '-admin', '-data', data], { input: PASSWORD + '\n' });
  if (added.status !== 0) throw new Error(`useradd failed: ${added.stderr}`);
  const child: ChildProcess = spawn(exe, ['serve', '-data', data, '-listen', `127.0.0.1:${port}`, '-sftp-listen=', '-domain', 'localhost'], {
    stdio: 'ignore',
  });
  const info = await waitFor(port);
  return {
    port,
    fingerprint: info.certificate.fingerprint,
    async stop() {
      await end(child);
      removeFolder(dir);
    },
  };
}

function getInfo(port: number): Promise<{ certificate: { fingerprint: string } }> {
  return new Promise((resolve, reject) => {
    const req = request({ host: '127.0.0.1', port, path: '/api/server', rejectUnauthorized: false, timeout: 2000 }, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => {
        try {
          resolve(JSON.parse(body));
        } catch (e) {
          reject(e);
        }
      });
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.end();
  });
}

async function waitFor(port: number) {
  for (let i = 0; i < 100; i++) {
    try {
      return await getInfo(port);
    } catch {
      await sleep(100);
    }
  }
  throw new Error(`the server on ${port} did not start`);
}

export interface App {
  page: Page;
  dataDir: string;
  stop(): Promise<void>;
}

/** Starts the desktop app and attaches to its window. */
export async function startApp(dataDir: string, debugPort: number): Promise<App> {
  const child = spawn(appExe, [], {
    env: {
      ...process.env,
      POTATODRIVE_DESKTOP_DATA: dataDir,
      WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${debugPort}`,
    },
    stdio: 'ignore',
  });
  let browser: Browser | undefined;
  for (let i = 0; i < 100 && !browser; i++) {
    try {
      browser = await chromium.connectOverCDP(`http://127.0.0.1:${debugPort}`);
    } catch {
      await sleep(200);
    }
  }
  if (!browser) {
    child.kill();
    throw new Error('could not attach to the app window');
  }
  let page: Page | undefined;
  for (let i = 0; i < 100 && !page; i++) {
    page = browser.contexts().flatMap((c) => c.pages()).find((p) => p.url().includes('tauri.localhost'));
    if (!page) await sleep(100);
  }
  if (!page) {
    child.kill();
    throw new Error('the app window did not open');
  }
  return {
    page,
    dataDir,
    async stop() {
      await browser?.close().catch(() => undefined);
      await end(child);
    },
  };
}
