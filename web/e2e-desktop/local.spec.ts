import { mkdirSync, mkdtempSync, readFileSync } from 'node:fs';
import { networkInterfaces, tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, test } from '@playwright/test';
import { type App, PASSWORD, buildServer, installServerBeside, portOpen, removeFolder, startApp, startServer, until } from './support';

const PORT = 18443;
const DEBUG_PORT = 9335;

// The app can run a server of its own. These tests start the real thing: the
// app, the server program it finds next to it, and a window onto the result.
test.describe.serial('the server on this computer', () => {
  let tmp: string;
  let exe: string;
  let installed: string | undefined;
  let dataDir: string;
  let app: App;

  const launch = async (dir = dataDir) => {
    app = await startApp(dir, DEBUG_PORT);
  };
  const card = () => app.page.getByRole('region', { name: 'This computer' });

  test.beforeAll(async () => {
    tmp = mkdtempSync(join(tmpdir(), 'pd-local-'));
    exe = buildServer(tmp);
    installed = installServerBeside(exe);
    dataDir = join(tmp, 'app');
    mkdirSync(dataDir);
    expect(await portOpen(PORT), `something already listens on ${PORT}`).toBe(false);
    await launch();
  });

  test.afterAll(async () => {
    await app?.stop();
    await until('the server to end', async () => !(await portOpen(PORT)), 10_000).catch(() => undefined);
    removeFolder(tmp);
    if (installed) removeFolder(installed);
  });

  test('offers it, and asks who the administrator is the first time', async () => {
    await expect(card()).toBeVisible();
    await expect(card().getByLabel('Administrator name')).toBeVisible();
    await expect(card().getByLabel('Administrator password')).toBeVisible();
    await expect(card().getByRole('button', { name: 'Start the server' })).toBeVisible();
  });

  test('starts it, trusts the certificate it made, and opens it', async () => {
    const { page } = app;
    await card().getByLabel('Administrator name').fill('owner');
    await card().getByLabel('Administrator password').fill(PASSWORD);
    await card().getByRole('button', { name: 'Start the server' }).click();
    await expect(card().getByText(`Running at localhost:${PORT}`)).toBeVisible({ timeout: 30_000 });

    const row = page.getByRole('listitem').filter({ hasText: 'This computer' });
    await expect(row.getByText('Own certificate')).toBeVisible();
    await row.getByRole('button', { name: 'Connect' }).click();
    await page.waitForURL(`https://localhost:${PORT}/**`);
    await page.getByLabel('Name').fill('owner');
    await page.getByLabel('Password').fill(PASSWORD);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(page.getByRole('heading', { level: 1 })).not.toHaveText('Sign in');
  });

  test('can be reached from this computer only', async () => {
    expect(await portOpen(PORT, '127.0.0.1')).toBe(true);
    const others = Object.values(networkInterfaces())
      .flat()
      .filter((i) => i !== undefined && i.family === 'IPv4' && !i.internal)
      .map((i) => i?.address ?? '');
    test.skip(others.length === 0, 'this computer has no other address to try');
    for (const address of others) {
      expect(await portOpen(PORT, address), `the server answers on ${address}`).toBe(false);
    }
  });

  test('ends with the app, even when the app does not get to say goodbye', async () => {
    await app.stop();
    await until('the server to end with the app', async () => !(await portOpen(PORT)), 10_000);
  });

  test('starts again by itself next time, and does not ask for the administrator again', async () => {
    await launch();
    await until('the server to start by itself', () => portOpen(PORT), 30_000);
    await expect(card().getByText(`Running at localhost:${PORT}`)).toBeVisible({ timeout: 10_000 });
    await expect(card().getByLabel('Administrator name')).toHaveCount(0);
  });

  test('stops when asked, and stays stopped the next time', async () => {
    await card().getByRole('button', { name: 'Stop the server' }).click();
    await until('the server to stop', async () => !(await portOpen(PORT)), 10_000);
    await expect(card().getByRole('button', { name: 'Start the server' })).toBeVisible();

    await app.stop();
    await launch();
    await expect(card().getByRole('button', { name: 'Start the server' })).toBeVisible();
    await app.page.waitForTimeout(3000);
    expect(await portOpen(PORT), 'the server started although it was stopped').toBe(false);
  });

  test('does not trust whatever else answers on its port', async () => {
    await app.stop();
    const impostor = await startServer(exe, PORT);
    try {
      const fresh = join(tmp, 'app2');
      mkdirSync(fresh);
      await launch(fresh);
      await card().getByLabel('Administrator name').fill('owner');
      await card().getByLabel('Administrator password').fill(PASSWORD);
      await card().getByRole('button', { name: 'Start the server' }).click();
      await expect(card().getByRole('alert')).toContainText(/in use|another certificate/, { timeout: 40_000 });
      await expect(card().getByText('Running at')).toHaveCount(0);
      expect(() => readFileSync(join(fresh, 'servers.json')), 'the impostor was saved as a server').toThrow();
      expect(await portOpen(PORT)).toBe(true);
    } finally {
      await impostor.stop();
    }
  });
});
