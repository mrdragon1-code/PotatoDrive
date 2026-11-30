import { createHash } from 'node:crypto';
import { statSync } from 'node:fs';
import type { Page } from '@playwright/test';
import { expect, test, signIn, signOut } from './support';

// Both projects (desktop and phone) share one server, so what a test creates
// carries the project's name.
const unique = (what: string) => `${what}-${test.info().project.name}-${Date.now() % 100000}`;

const row = (page: Page, name: string) => page.getByRole('row').filter({ hasText: name });

test.describe('browsing', () => {
  test('folders come first, and a folder opens with a breadcrumb', async ({ page }) => {
    await signIn(page, 'luca');
    await page.goto('/files/docs');
    const names = await page.getByRole('row').locator('.name').allInnerTexts();
    expect(names.slice(0, 2)).toEqual(['inbox', 'reports']); // folders first, by name
    expect(names).toContain('readme.txt');
    await page.getByRole('link', { name: 'reports' }).first().click();
    await expect(page).toHaveURL(/\/files\/docs\/reports$/);
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('reports');
    await expect(page.getByRole('navigation', { name: 'Location' }).getByRole('link', { name: 'docs' })).toBeVisible();
    await expect(row(page, 'q3-report.pdf')).toBeVisible();
    await page.reload();
    await expect(row(page, 'q3-report.pdf')).toBeVisible();
  });

  test('a share that is not shared answers like one that does not exist', async ({ page }) => {
    await signIn(page, 'luca');
    await page.goto('/files/shared-by-nobody');
    await expect(page.getByRole('alert')).toContainText('no share with that name');
    await expect(page.getByText('secret.txt')).toHaveCount(0);
  });

  test('the first share opens when none is named', async ({ page }) => {
    await signIn(page, 'luca');
    await page.goto('/files');
    await expect(page).toHaveURL(/\/files\/docs$/);
  });

  test('read-only access hides what cannot be done', async ({ page }) => {
    await signIn(page, 'luca');
    await page.goto('/files/photos');
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('photos');
    await expect(page.getByRole('button', { name: 'Upload' })).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'New folder' })).toHaveCount(0);
    await page.getByRole('link', { name: 'wedding' }).first().click();
    await row(page, 'IMG_0001.jpg').getByRole('checkbox').click();
    await expect(page.getByRole('button', { name: 'Delete' })).toHaveCount(0);
    await expect(page.getByRole('link', { name: 'Download' })).toBeVisible();
  });

  test('sorting by size and filtering by name', async ({ page }) => {
    await signIn(page, 'luca');
    await page.goto('/files/docs/reports');
    await page.getByRole('columnheader', { name: 'Size' }).getByRole('button').click();
    await expect(page.getByRole('columnheader', { name: 'Size' })).toHaveAttribute('aria-sort', 'ascending');
    const first = await page.getByRole('row').nth(1).locator('.name').innerText(); // row 0 is the header
    expect(first).toBe('archive'); // folders stay first
    await page.getByLabel('Filter this folder').fill('budget');
    await expect(page.getByRole('row')).toHaveCount(2);
    await page.getByLabel('Filter this folder').fill('nothing like this');
    await expect(page.getByText('No match')).toBeVisible();
    await page.getByRole('button', { name: 'Clear the filter' }).click();
    await expect(row(page, 'budget-2026.xlsx')).toBeVisible();
  });

  test('a file downloads with its name and content', async ({ page }) => {
    await signIn(page, 'luca');
    await page.goto('/files/docs');
    const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('link', { name: 'readme.txt' }).click()]);
    expect(download.suggestedFilename()).toBe('readme.txt');
    const path = await download.path();
    expect(statSync(path).size).toBe(120);
  });
});

test.describe('changing things', () => {
  test('create, rename, move and delete a folder, with confirmation by name', async ({ page }) => {
    const a = unique('made');
    const b = unique('renamed');
    await signIn(page, 'luca');
    await page.goto('/files/docs');

    await page.getByRole('button', { name: 'New folder' }).click();
    await page.getByLabel('Folder name').fill(a);
    await page.getByRole('button', { name: 'Create' }).click();
    await expect(row(page, a)).toBeVisible();

    await row(page, a).getByRole('checkbox').click();
    await page.getByRole('button', { name: 'Rename' }).click();
    await page.getByLabel('New name').fill(b);
    await page.getByRole('button', { name: 'Rename', exact: true }).last().click();
    await expect(row(page, b)).toBeVisible();
    await expect(row(page, a)).toHaveCount(0);

    await row(page, b).getByRole('checkbox').click();
    await page.getByRole('button', { name: 'Move' }).click();
    await page.getByLabel('To the folder').fill('reports');
    await page.getByRole('button', { name: 'Move', exact: true }).last().click();
    await expect(row(page, b)).toHaveCount(0);
    await page.goto('/files/docs/reports');
    await expect(row(page, b)).toBeVisible();

    await row(page, b).getByRole('checkbox').click();
    await page.getByRole('button', { name: 'Delete' }).click();
    const dialog = page.getByRole('alertdialog');
    await expect(dialog).toContainText(`Delete “${b}”?`);
    await expect(dialog).toContainText('Folders are deleted with everything inside them');
    await dialog.getByRole('button', { name: 'Cancel' }).click();
    await expect(row(page, b)).toBeVisible();
    await page.getByRole('button', { name: 'Delete' }).click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click();
    await expect(row(page, b)).toHaveCount(0);
  });

  test('a name the server refuses is explained', async ({ page }) => {
    await signIn(page, 'luca');
    await page.goto('/files/docs');
    await page.getByRole('button', { name: 'New folder' }).click();
    await page.getByLabel('Folder name').fill('CON');
    await page.getByRole('button', { name: 'Create' }).click();
    await expect(page.getByRole('dialog').getByRole('alert')).toContainText('cannot be used');
    await page.getByRole('button', { name: 'Cancel' }).click();
    await expect(page.getByRole('dialog')).toHaveCount(0);
  });

  test('keyboard: arrows move, space selects, delete asks, escape clears', async ({ page, isMobile }) => {
    test.skip(isMobile, 'a keyboard test');
    const name = unique('keys');
    await signIn(page, 'luca');
    await page.goto('/files/docs');
    await page.getByRole('button', { name: 'New folder' }).click();
    await page.getByLabel('Folder name').fill(name);
    await page.getByRole('button', { name: 'Create' }).click();
    await row(page, name).focus();
    await page.keyboard.press(' ');
    await expect(page.getByText('1 selected')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByText('1 selected')).toHaveCount(0);
    await page.keyboard.press('Delete');
    await expect(page.getByRole('alertdialog')).toContainText(`Delete “${name}”?`);
    await page.keyboard.press('Escape');
    await expect(page.getByRole('alertdialog')).toHaveCount(0);
    await expect(row(page, name)).toBeFocused();
    await page.keyboard.press('Delete');
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click();
    await expect(row(page, name)).toHaveCount(0);
  });
  test('a destructive dialog starts on Cancel, ignores the filter shortcut, and focus lands on the page after', async ({ page, isMobile }) => {
    test.skip(isMobile, 'a keyboard test');
    const name = unique('careful');
    await signIn(page, 'luca');
    await page.goto('/files/docs');
    await page.getByRole('button', { name: 'New folder' }).click();
    await page.getByLabel('Folder name').fill(name);
    await page.getByRole('button', { name: 'Create' }).click();

    // Delete on a focused row opens the dialog without a selection, so the
    // filter box is on the page, behind it.
    await row(page, name).focus();
    await page.keyboard.press('Delete');
    const dialog = page.getByRole('alertdialog');
    // A stray Enter must not delete anything.
    await expect(dialog.getByRole('button', { name: 'Cancel' })).toBeFocused();
    // The "/" shortcut belongs to the page behind, not to an open dialog.
    await page.keyboard.press('/');
    await expect(page.getByLabel('Filter this folder')).not.toBeFocused();
    await page.keyboard.press('Enter');
    await expect(dialog).toHaveCount(0);
    await expect(row(page, name)).toBeVisible();

    // The row that had focus is gone after the delete: focus must not be lost
    // to the page body.
    await row(page, name).focus();
    await page.keyboard.press('Delete');
    await dialog.getByRole('button', { name: 'Delete' }).click();
    await expect(row(page, name)).toHaveCount(0);
    await expect(page.locator('#main')).toBeFocused();
  });

  test('a slow answer for a folder already left does not replace the one now shown', async ({ page }) => {
    await signIn(page, 'luca');
    await page.goto('/files/docs');
    await page.route('**/api/shares/docs/list/reports', async (route) => {
      await new Promise((r) => setTimeout(r, 1500));
      await route.continue().catch(() => {}); // the page may have given up on it
    });
    await page.getByRole('link', { name: 'reports' }).first().click();
    await expect(page).toHaveURL(/\/files\/docs\/reports$/);
    // Back to the share before reports has answered.
    await page.getByRole('navigation', { name: 'Location' }).getByRole('link', { name: 'docs' }).click();
    await expect(page).toHaveURL(/\/files\/docs$/);
    await expect(row(page, 'readme.txt')).toBeVisible();
    await page.waitForTimeout(2200); // long enough for the old answer to arrive
    await expect(row(page, 'readme.txt')).toBeVisible();
    await expect(row(page, 'q3-report.pdf')).toHaveCount(0);
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('docs');
  });

  test('signing out forgets the uploads of the person who left', async ({ page }) => {
    const file = `${unique('forgotten')}.txt`;
    await signIn(page, 'luca');
    await page.goto('/files/docs');
    await page.locator('input[type=file]').setInputFiles({ name: file, mimeType: 'text/plain', buffer: Buffer.from('x') });
    await expect(page.getByRole('region', { name: 'Uploads' })).toContainText('Uploaded');
    await signOut(page);
    await signIn(page, 'marta');
    await expect(page.getByRole('region', { name: 'Uploads' })).toHaveCount(0);
    // (The file's name may still appear in an administrator's activity list.)

    // Clean up as luca.
    await signOut(page);
    await signIn(page, 'luca');
    await page.goto('/files/docs');
    await row(page, file).getByRole('checkbox').click();
    await page.getByRole('button', { name: 'Delete' }).click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click();
    await expect(row(page, file)).toHaveCount(0);
  });
});

test.describe('uploading', () => {
  test('a file arrives, and sending it again asks before replacing', async ({ page }) => {
    const file = `${unique('upload')}.txt`;
    await signIn(page, 'luca');
    await page.goto('/files/docs');
    await page.locator('input[type=file]').setInputFiles({ name: file, mimeType: 'text/plain', buffer: Buffer.from('first') });
    await expect(page.getByRole('region', { name: 'Uploads' })).toContainText('Uploaded');
    await expect(row(page, file)).toBeVisible();

    await page.getByRole('button', { name: 'Clear finished' }).click();
    await page.locator('input[type=file]').setInputFiles({ name: file, mimeType: 'text/plain', buffer: Buffer.from('second, longer') });
    const dialog = page.getByRole('alertdialog');
    await expect(dialog).toContainText(`Replace “${file}”?`);
    await dialog.getByRole('button', { name: 'Cancel' }).click();
    await expect(row(page, file)).toContainText('5 B');
    await page.locator('input[type=file]').setInputFiles({ name: file, mimeType: 'text/plain', buffer: Buffer.from('second, longer') });
    await page.getByRole('alertdialog').getByRole('button', { name: 'Replace' }).click();
    await expect(row(page, file)).toContainText('14 B');

    await row(page, file).getByRole('checkbox').click();
    await page.getByRole('button', { name: 'Delete' }).click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click();
    await expect(row(page, file)).toHaveCount(0);
  });

  test('an upload that loses its connection resumes where the server stopped', async ({ page }) => {
    test.setTimeout(90_000);
    const file = `${unique('big')}.bin`;
    const bytes = Buffer.alloc(20 * 1024 * 1024, 7); // three pieces of 8 MiB
    bytes.writeUInt32BE(0xdecafbad, 0);
    await signIn(page, 'luca');
    await page.goto('/files/docs');

    const offsets: string[] = [];
    let cut = false;
    await page.route('**/api/uploads/*', async (route) => {
      const req = route.request();
      if (req.method() !== 'PATCH') return route.continue();
      offsets.push(req.headers()['upload-offset'] ?? '');
      if (!cut && offsets.length === 2) {
        cut = true; // the second piece never arrives
        return route.abort('connectionreset');
      }
      return route.continue();
    });

    await page.locator('input[type=file]').setInputFiles({ name: file, mimeType: 'application/octet-stream', buffer: bytes });
    await expect(page.getByRole('region', { name: 'Uploads' })).toContainText('Uploaded', { timeout: 60_000 });
    expect(cut).toBe(true);
    // 0, then 8 MiB twice (the retry), then 16 MiB.
    expect(offsets).toEqual(['0', String(8 << 20), String(8 << 20), String(16 << 20)]);

    const sum = await page.evaluate(async (url) => {
      const r = await fetch(url);
      const buf = await r.arrayBuffer();
      const hash = await crypto.subtle.digest('SHA-256', buf);
      return { size: buf.byteLength, hash: [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, '0')).join('') };
    }, `/api/shares/docs/download/${file}`);
    expect(sum.size).toBe(bytes.length);
    expect(sum.hash).toBe(createHash('sha256').update(bytes).digest('hex'));

    await row(page, file).getByRole('checkbox').click();
    await page.getByRole('button', { name: 'Delete' }).click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click();
    await expect(row(page, file)).toHaveCount(0);
  });

  test('a cancelled upload leaves nothing behind', async ({ page }) => {
    test.setTimeout(60_000);
    const file = `${unique('cancel')}.bin`;
    await signIn(page, 'luca');
    await page.goto('/files/docs');
    // Hold the first piece so there is time to cancel.
    await page.route('**/api/uploads/*', async (route) => {
      if (route.request().method() === 'PATCH') await new Promise((r) => setTimeout(r, 3000));
      await route.continue();
    });
    await page.locator('input[type=file]').setInputFiles({ name: file, mimeType: 'application/octet-stream', buffer: Buffer.alloc(9 * 1024 * 1024) });
    await page.getByRole('button', { name: `Cancel upload of ${file}` }).click();
    await expect(page.getByRole('region', { name: 'Uploads' })).toContainText('Cancelled');
    await page.reload();
    await expect(row(page, file)).toHaveCount(0);
    await expect(page.getByText('.pdupload')).toHaveCount(0);
  });
});
