import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import { expect, test, signIn, openMenu, visitor } from './support';

// Every screen, in both themes, against WCAG 2.0 and 2.1 level A and AA:
// colour contrast, names for controls, landmarks, focus order, ARIA use.
async function clean(page: Page, label: string): Promise<void> {
  const result = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  const found = result.violations.map(
    (v) =>
      `${v.id} (${v.impact}): ${v.help}\n    ${v.nodes
        .slice(0, 4)
        .map((n) => `${n.target.join(' ')}${n.any[0]?.message ? ' — ' + n.any[0].message : ''}`)
        .join('\n    ')}`,
  );
  expect(found, label).toEqual([]);
}

for (const scheme of ['light', 'dark'] as const) {
  test.describe(`${scheme} theme`, () => {
    test.beforeEach(async ({ page }) => {
      await page.emulateMedia({ colorScheme: scheme });
    });

    test('sign in, with the code step', async ({ page }) => {
      await page.goto('/login');
      await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
      await clean(page, 'sign in');
    });

    test('overview', async ({ page }) => {
      await signIn(page, 'marta');
      await expect(page.getByText('Space by share')).toBeVisible();
      await page.waitForTimeout(300);
      await clean(page, 'overview');
    });

    test('files, with a selection and with each dialog', async ({ page }) => {
      await signIn(page, 'marta');
      await page.goto('/files/docs/reports');
      await expect(page.getByRole('row').nth(1)).toBeVisible();
      await clean(page, 'files');

      await page.getByRole('checkbox', { name: 'Select q3-report.pdf' }).click();
      await clean(page, 'files with a selection');

      await page.getByRole('button', { name: 'Delete' }).click();
      await expect(page.getByRole('alertdialog')).toBeVisible();
      await page.waitForTimeout(400);
      await clean(page, 'delete dialog');
      await page.keyboard.press('Escape');

      await page.getByRole('button', { name: 'Move' }).click();
      await page.waitForTimeout(400);
      await clean(page, 'move dialog');
      await page.keyboard.press('Escape');

      await page.getByRole('button', { name: 'Share link' }).click();
      await page.waitForTimeout(500);
      await clean(page, 'share sheet');
    });

    test('security, with its dialogs', async ({ page }) => {
      await signIn(page, 'marta');
      await page.goto('/security');
      await expect(page.getByRole('heading', { name: 'Security' })).toBeVisible();
      await clean(page, 'security');

      await page.getByRole('button', { name: 'Add key' }).click();
      await page.waitForTimeout(400);
      await clean(page, 'add key dialog');
      await page.keyboard.press('Escape');

      await page.getByRole('button', { name: 'Turn on' }).click();
      await expect(page.getByRole('img', { name: 'QR code for your authenticator app' })).toBeVisible();
      await page.waitForTimeout(500);
      await clean(page, 'authenticator sheet');
    });

    test('access: shares, people, groups, audit log', async ({ page }) => {
      await signIn(page, 'marta');
      await page.goto('/access/shares');
      await expect(page.getByRole('heading', { name: 'docs', level: 2 })).toBeVisible();
      await clean(page, 'access shares');

      await page.getByRole('button', { name: 'Add person or group' }).click();
      await page.waitForTimeout(400);
      await clean(page, 'add rule dialog');
      await page.keyboard.press('Escape');

      await page.goto('/access/people');
      await expect(page.getByRole('region', { name: 'People' })).toBeVisible();
      await clean(page, 'people');

      await page.goto('/access/groups');
      await expect(page.getByRole('region', { name: 'Groups' })).toBeVisible();
      await clean(page, 'groups');

      await page.goto('/access/audit');
      await expect(page.getByRole('region', { name: 'Audit log' })).toContainText('login.password');
      await clean(page, 'audit log');
    });

    test('public link pages', async ({ page, browser }) => {
      await signIn(page, 'marta');
      const make = async (path: string, password?: string) => {
        const res = await page.request.post('/api/shares/docs/links', { data: { path, kind: 'download', password: password ?? '', expiresInHours: 1 } });
        expect(res.status()).toBe(201);
        return `/s/${((await res.json()) as { token: string }).token}`;
      };
      const locked = await make('contract-signed.pdf', 'a link password');
      const open = await make('reports');

      const v = await visitor(browser);
      await v.page.emulateMedia({ colorScheme: scheme });
      await v.page.goto(locked);
      await expect(v.page.getByRole('heading', { name: 'This link needs a password' })).toBeVisible();
      await clean(v.page, 'public: password');
      await v.page.goto(open);
      await expect(v.page.getByRole('link', { name: 'q3-report.pdf' })).toBeVisible();
      await clean(v.page, 'public: folder');
      await v.page.goto('/s/not-a-link');
      await expect(v.page.getByRole('heading', { name: 'This link does not work' })).toBeVisible();
      await clean(v.page, 'public: gone');
      await v.close();
    });

    test('the menu drawer on a phone', async ({ page, isMobile }) => {
      test.skip(!isMobile, 'the drawer exists on narrow screens');
      await signIn(page, 'marta');
      await openMenu(page);
      await page.waitForTimeout(500);
      await clean(page, 'drawer');
    });
  });
}
