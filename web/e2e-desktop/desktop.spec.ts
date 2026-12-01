import { mkdirSync, mkdtempSync, readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, test } from '@playwright/test';
import { type App, PASSWORD, type Server, appExe, buildServer, removeFolder, startApp, startServer } from './support';

const PORT = 18461;
const DEBUG_PORT = 9333;
const ADDRESS = `localhost:${PORT}`;

// One app and one server for the whole file: the steps build on each other,
// the way a person's first minutes with the app do.
test.describe.serial('the desktop app', () => {
  let tmp: string;
  let exe: string;
  let server: Server;
  let app: App;
  const listFile = () => join(app.dataDir, 'servers.json');
  const saved = (): { name: string; origin: string; pin: string | null }[] => JSON.parse(readFileSync(listFile(), 'utf8'));

  test.beforeAll(async () => {
    tmp = mkdtempSync(join(tmpdir(), 'pd-desktop-'));
    exe = buildServer(tmp);
    server = await startServer(exe, PORT);
    mkdirSync(join(tmp, 'app'));
    app = await startApp(join(tmp, 'app'), DEBUG_PORT);
  });

  test.afterAll(async () => {
    await app?.stop();
    await server?.stop();
    removeFolder(tmp);
  });

  test('opens on the list of servers, which is empty', async () => {
    const { page } = app;
    await expect(page.getByRole('heading', { name: 'Servers', level: 1 })).toBeVisible();
    await expect(page.getByText('No server yet')).toBeVisible();
  });

  test('refuses what is not an https address, and says when nothing answers', async () => {
    const { page } = app;
    const check = async (address: string) => {
      await page.getByLabel('Address').fill(address);
      await page.getByRole('button', { name: 'Check the server' }).click();
    };
    await check(`http://${ADDRESS}`);
    await expect(page.getByRole('alert')).toContainText('https');
    await check(`${ADDRESS}/files`);
    await expect(page.getByRole('alert')).toContainText('only the host and port');
    await check('localhost:18999');
    await expect(page.getByRole('alert')).toContainText('Could not reach');
    expect(() => readFileSync(listFile())).toThrow();
  });

  test('shows the certificate of a server it does not know, and adds it only once it is trusted', async () => {
    const { page } = app;
    await page.getByLabel('Address').fill(ADDRESS);
    await page.getByRole('button', { name: 'Check the server' }).click();

    // The step that decides whether to trust a certificate is announced by moving to it.
    await expect(page.getByRole('heading', { name: 'Check this certificate' })).toBeFocused();

    // The fingerprint on screen is the one the server publishes.
    for (const half of [server.fingerprint.slice(0, 48), server.fingerprint.slice(48)]) {
      await expect(page.getByText(half.replace(/:$/, ''), { exact: false }).first()).toBeVisible();
    }
    await expect(page.getByText('This computer does not know it')).toBeVisible();
    expect(() => readFileSync(listFile()), 'nothing is saved before the person trusts it').toThrow();

    await page.getByRole('button', { name: 'Trust this certificate and add' }).click();
    const row = page.getByRole('listitem').filter({ hasText: ADDRESS });
    await expect(row).toBeVisible();
    await expect(row.getByText('Own certificate')).toBeVisible();

    const [entry] = saved();
    expect(entry.origin).toBe(`https://${ADDRESS}`);
    expect(entry.pin).toBe(server.fingerprint.replaceAll(':', '').toLowerCase());
  });

  test('opens the server inside the window and signs in', async () => {
    const { page } = app;
    await page.getByRole('button', { name: 'Connect' }).click();
    await page.waitForURL(`https://${ADDRESS}/**`);
    await page.getByLabel('Name').fill('marta');
    await page.getByLabel('Password').fill(PASSWORD);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(page.getByRole('heading', { level: 1 })).not.toHaveText('Sign in');
    await expect(page.getByRole('navigation').first()).toBeVisible();
  });

  test('gives the server no way to call the program', async () => {
    const { page } = app;
    const answer = await page.evaluate(async () => {
      const internals = (window as unknown as { __TAURI_INTERNALS__?: { invoke(c: string, a?: object): Promise<unknown> } }).__TAURI_INTERNALS__;
      if (!internals) return 'no bridge';
      try {
        return { allowed: await internals.invoke('list_servers') };
      } catch (e) {
        return `refused: ${String(e)}`;
      }
    });
    expect(typeof answer === 'string', `the page got an answer from the program: ${JSON.stringify(answer)}`).toBe(true);
    expect(answer).toMatch(/^(no bridge|refused: .*not allowed)/);
  });

  test('keeps the window on the chosen server', async () => {
    const { page } = app;
    const here = `https://${ADDRESS}/`;
    for (const target of [
      'https://example.invalid/',
      `http://${ADDRESS}/`,
      `https://localhost:${PORT + 1}/`,
      'file:///C:/Windows/win.ini',
      'about:blank',
      'data:text/html,<p>other</p>',
    ]) {
      await page.evaluate((t) => void (location.href = t), target).catch(() => undefined);
      await page.waitForTimeout(600);
      expect(page.url().startsWith(here), `the window went to ${target} and is now at ${page.url()}`).toBe(true);
    }
    const opened = await page.evaluate(() => window.open(location.origin + '/') !== null);
    expect(opened, 'a page opened a new window').toBe(false);
    await page.waitForTimeout(400);
    expect(page.context().pages().filter((p) => !p.url().startsWith('devtools')).length).toBe(1);
  });

  test('refuses a different certificate from the one that was trusted', async () => {
    const { page } = app;
    const reaches = () => page.evaluate(() => fetch('/api/server').then(() => 'answered', () => 'refused'));
    expect(await reaches(), 'the trusted certificate was not accepted').toBe('answered');

    // The server is replaced by one with a new data folder, so a new certificate,
    // while the window is open on it.
    await server.stop();
    server = await startServer(exe, PORT);
    expect(server.fingerprint.replaceAll(':', '').toLowerCase()).not.toBe(saved()[0].pin);

    // The window keeps showing the page it had, but nothing the new server
    // sends is let in: not a reload, not a request from the page.
    const reload = await page.reload().then(() => 'loaded', (e: Error) => e.message);
    expect(reload, 'the window loaded a server with a certificate nobody trusted').toMatch(/ERR_ABORTED|ERR_CERT/);
    expect(await reaches(), 'a request got through to a server with a certificate nobody trusted').toBe('refused');
  });

  test('explains a changed certificate in the list, before connecting', async () => {
    const { page } = app;
    await page.goto('https://tauri.localhost/desktop.html');
    await page.getByRole('button', { name: 'Connect' }).click();
    await expect(page.getByRole('alert')).toContainText('not the one you trusted');
    await expect(page.getByRole('heading', { name: 'Servers', level: 1 })).toBeVisible();
  });

  test('is not shown inside another page', async () => {
    const { page } = app;
    // Only the app's own page can frame it at all, and it must not show up there.
    await page.evaluate(() => {
      const frame = document.createElement('iframe');
      frame.id = 'trap';
      frame.src = location.href;
      document.body.append(frame);
    });
    await page.waitForTimeout(1500);
    const inner = page.frames().filter((f) => f !== page.mainFrame());
    for (const frame of inner) {
      // A refused frame shows the browser's own error page, which is fine.
      expect(await frame.getByRole('heading', { name: 'Servers' }).count(), `the picker was shown inside a frame at ${frame.url()}`).toBe(0);
      expect(await frame.getByRole('button', { name: 'Connect' }).count()).toBe(0);
    }
    await page.evaluate(() => document.getElementById('trap')?.remove());
  });

  test('removes a server from the list', async () => {
    const { page } = app;
    await page.getByRole('button', { name: /^Remove / }).click();
    await page.getByRole('button', { name: 'Remove server' }).click();
    await expect(page.getByText('No server yet')).toBeVisible();
    await expect(page.locator('#main'), 'focus was lost with the row that went away').toBeFocused();
    expect(saved()).toEqual([]);
  });

  test('a second start brings the first window forward instead of opening another app', async () => {
    const second = spawnSync(appExe, [], {
      env: { ...process.env, POTATODRIVE_DESKTOP_DATA: join(tmp, 'app'), WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${DEBUG_PORT}` },
      timeout: 20_000,
    });
    expect(second.error, 'the second copy kept running').toBeUndefined();
    expect(second.status).toBe(0);
    await expect(app.page.getByRole('heading', { name: 'Servers', level: 1 })).toBeVisible();
  });
});
