import type { Page } from '@playwright/test';
import { expect, test, signIn, spendWrongAttempt, visitor } from './support';

const LINK_PASSWORD = 'a link password';

/** Makes a share link through the sheet, as marta, and returns the address it shows once. */
async function makeLink(page: Page, opts: { select?: string; folder?: boolean; upload?: boolean; password?: string }): Promise<string> {
  if (opts.select) await page.getByRole('checkbox', { name: `Select ${opts.select}` }).click();
  await page.getByRole('button', { name: opts.folder ? 'Share this folder' : 'Share link' }).click();
  const sheet = page.getByRole('dialog');
  if (opts.upload) await sheet.getByRole('radio', { name: 'Upload' }).click();
  const pw = sheet.getByRole('switch', { name: 'Password' });
  if (!opts.password) await pw.click();
  else await sheet.getByLabel('Link password').fill(opts.password);
  await sheet.getByRole('button', { name: 'Create link' }).click();
  const url = await sheet.locator('.copybox code').innerText();
  expect(url).toMatch(/\/s\/[A-Za-z0-9_-]{20,}$/);
  await expect(sheet.getByRole('button', { name: 'Done' })).toBeFocused();
  // The address is shown once: Escape must not close the sheet that holds it.
  await page.keyboard.press('Escape');
  await expect(sheet.getByRole('heading', { name: 'Link ready' })).toBeVisible();
  await sheet.getByRole('button', { name: 'Done' }).click();
  return url;
}

test.describe('a link to a file', () => {
  test('asks for the password, hands the file over, and stops when turned off', async ({ page, browser, isMobile }) => {
    await signIn(page, 'marta');
    await page.goto('/files/docs');
    const url = await makeLink(page, { select: 'readme.txt', password: LINK_PASSWORD });

    const v = await visitor(browser);
    await v.page.goto(url);
    await expect(v.page.getByRole('heading', { name: 'This link needs a password' })).toBeVisible();
    // Nothing about the content is shown before the password.
    await expect(v.page.getByText('readme.txt')).toHaveCount(0);
    if (!isMobile) {
      spendWrongAttempt();
      await v.page.getByLabel('Password').fill('not the password');
      await v.page.getByRole('button', { name: 'Open' }).click();
      await expect(v.page.getByRole('alert')).toContainText('not right');
    }
    await v.page.getByLabel('Password').fill(LINK_PASSWORD);
    await v.page.getByRole('button', { name: 'Open' }).click();
    await expect(v.page.getByRole('heading', { name: 'readme.txt' })).toBeVisible();

    const download = v.page.getByRole('link', { name: 'Download' });
    const res = await v.page.request.get((await download.getAttribute('href')) ?? '');
    expect(res.status()).toBe(200);
    expect((await res.body()).length).toBe(120);
    expect(res.headers()['content-disposition']).toContain('readme.txt');

    // Turn it off from the sheet; the visitor's next visit finds nothing. The
    // file is still selected from making the link.
    await page.getByRole('button', { name: 'Share link' }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Revoke' }).click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Turn off' }).click();
    await expect(page.getByRole('status')).toContainText('Link turned off');
    await page.keyboard.press('Escape');

    await v.page.reload();
    await expect(v.page.getByRole('heading', { name: 'This link does not work' })).toBeVisible();
    await v.close();
  });

  test('an unknown link says so without saying why', async ({ browser }) => {
    const v = await visitor(browser);
    await v.page.goto('/s/this-is-not-a-link-at-all');
    await expect(v.page.getByRole('heading', { name: 'This link does not work' })).toBeVisible();
    await v.close();
  });
});

test.describe('a link to a folder', () => {
  test('lists it, opens a sub-folder, and goes back', async ({ page, browser }) => {
    await signIn(page, 'marta');
    await page.goto('/files/docs');
    const url = await makeLink(page, { select: 'reports', password: undefined });

    const v = await visitor(browser);
    await v.page.goto(url);
    await expect(v.page.getByRole('heading', { name: 'reports' })).toBeVisible();
    await expect(v.page.getByRole('link', { name: 'q3-report.pdf' })).toBeVisible();
    await v.page.getByRole('button', { name: 'archive' }).click();
    await expect(v.page.getByRole('heading', { name: 'archive' })).toBeVisible();
    await expect(v.page.getByRole('link', { name: 'old.txt' })).toBeVisible();
    await v.page.getByRole('button', { name: 'Back' }).click();
    await expect(v.page.getByRole('link', { name: 'budget-2026.xlsx' })).toBeVisible();
    await v.close();
  });
});

test.describe('an upload link', () => {
  test('takes files into the folder without showing what is in it', async ({ page, browser }) => {
    const name = `from-visitor-${test.info().project.name}.txt`;
    await signIn(page, 'marta');
    await page.goto('/files/docs');
    await page.getByRole('link', { name: 'inbox' }).first().click();
    const url = await makeLink(page, { folder: true, upload: true, password: undefined });

    const v = await visitor(browser);
    await v.page.goto(url);
    await expect(v.page.getByRole('heading', { name: 'Send files' })).toBeVisible();
    await expect(v.page.getByText('.keep')).toHaveCount(0);
    await v.page.locator('input[type=file]').setInputFiles({ name, mimeType: 'text/plain', buffer: Buffer.from('hello from outside') });
    await expect(v.page.getByRole('list', { name: 'Files sent' })).toContainText('Sent');
    await v.close();

    await page.reload();
    const row = page.getByRole('row').filter({ hasText: name });
    await expect(row).toContainText('18 B');
    await row.getByRole('checkbox').click();
    await page.getByRole('button', { name: 'Delete' }).click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete' }).click();
    await expect(row).toHaveCount(0);
  });
});
