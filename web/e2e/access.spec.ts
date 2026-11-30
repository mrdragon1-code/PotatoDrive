import { resolve } from 'node:path';
import type { Page } from '@playwright/test';
import { expect, test, signIn, project, visitor } from './support';

const row = (page: Page, text: string) => page.locator('.srow').filter({ hasText: text });
const folderFor = (name: string) => resolve('e2e/.data/shares', name);

test.describe('who can reach it', () => {
  test('a member has no Access link and the admin interface does not answer them', async ({ page }) => {
    await signIn(page, 'luca');
    await expect(page.getByRole('link', { name: 'Access' })).toHaveCount(0);
    await page.goto('/access');
    await expect(page.getByRole('heading', { name: 'Nothing here' })).toBeVisible();
    const res = await page.request.get('/api/admin/users');
    expect(res.status()).toBe(404);
  });
});

test.describe('shares and who may open them', () => {
  test('publish a folder, give access, change it, deny it, remove it, stop sharing', async ({ page, browser }) => {
    const p = project();
    const share = `extra-${p}`;
    const member = `member-${p}`;
    await signIn(page, 'marta');
    await page.goto('/access/shares');

    await page.getByRole('button', { name: 'Publish a folder' }).first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toContainText('The folder must be inside one of');
    await dialog.getByLabel('Name people will see').fill(share);
    await dialog.getByLabel('Folder on this computer').fill(folderFor(share));
    await dialog.getByRole('button', { name: 'Publish' }).click();
    await expect(page.getByRole('status')).toContainText(`Published “${share}”`);
    await expect(page).toHaveURL(/\/access\/shares\/\d+$/);
    await expect(page.getByRole('heading', { name: share })).toBeVisible();
    await expect(page.getByText('Nobody can open this share yet')).toBeVisible();

    // A folder outside the allowed roots is refused with a reason.
    await page.getByRole('button', { name: 'Publish a folder' }).first().click();
    await page.getByRole('dialog').getByLabel('Name people will see').fill(`outside-${p}`);
    await page.getByRole('dialog').getByLabel('Folder on this computer').fill(resolve('e2e'));
    await page.getByRole('dialog').getByRole('button', { name: 'Publish' }).click();
    await expect(page.getByRole('dialog').getByRole('alert')).toContainText('inside one of the allowed share folders');
    await page.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click();

    const give = async (level: string, effect: string) => {
      await page.getByRole('button', { name: 'Add person or group' }).click();
      const d = page.getByRole('dialog');
      await d.getByLabel('Person or group').selectOption({ label: member });
      await d.getByLabel('Level').selectOption({ label: level });
      await d.getByLabel('Effect').selectOption({ label: effect });
      await d.getByRole('button', { name: 'Add' }).click();
      await expect(page.getByRole('dialog')).toHaveCount(0);
    };
    await give('Can change', 'Allow');
    await expect(page.locator('.rule').filter({ hasText: member })).toBeVisible();

    const v = await visitor(browser);
    await signIn(v.page, member);
    await v.page.goto(`/files/${share}`);
    await expect(v.page.getByRole('button', { name: 'New folder' })).toBeVisible();

    // Down to view-only: the same visitor loses the write buttons.
    await page.getByLabel(`Access of ${member}`).selectOption({ label: 'Can view' });
    await expect(page.getByLabel(`Access of ${member}`)).toHaveValue('read');
    await v.page.reload();
    await expect(v.page.getByRole('heading', { level: 1 })).toHaveText(share);
    await expect(v.page.getByRole('button', { name: 'New folder' })).toHaveCount(0);

    // A denial replaces the allowance, and the share disappears for them.
    await give('Can view', 'Deny');
    await expect(page.locator('.rule').filter({ hasText: member })).toContainText('denied');
    await v.page.reload();
    await expect(v.page.getByRole('alert')).toContainText('no share with that name');

    await page.getByRole('button', { name: `Remove ${member}` }).click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Remove' }).click();
    await expect(page.getByText('Nobody can open this share yet')).toBeVisible();

    await page.getByRole('button', { name: 'Stop sharing' }).click();
    await expect(page.getByRole('alertdialog')).toContainText('The files in the folder are not deleted');
    await page.getByRole('alertdialog').getByRole('button', { name: 'Stop sharing' }).click();
    await expect(page.getByRole('link', { name: new RegExp(`^${share}`) })).toHaveCount(0);
    await v.close();
  });
});

test.describe('people and groups', () => {
  test('add someone, set a password, turn them off and on, remove them', async ({ page, browser }) => {
    const p = project();
    const name = `new-${p}`;
    await signIn(page, 'marta');
    await page.goto('/access/people');

    // The administrator cannot lock themselves out from here.
    await expect(row(page, 'marta').getByRole('button', { name: 'Turn off' })).toBeDisabled();
    await expect(row(page, 'marta').getByRole('button', { name: 'Remove marta' })).toBeDisabled();

    await page.getByRole('button', { name: 'Add person' }).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel('Name', { exact: true }).fill(name);
    await dialog.getByLabel('First password').fill('first long password');
    await dialog.getByRole('button', { name: 'Add' }).click();
    await expect(row(page, name)).toContainText('Member');

    const v = await visitor(browser);
    await signIn(v.page, name, 'first long password');
    await v.page.context().clearCookies();

    await row(page, name).getByRole('button', { name: 'Set password' }).click();
    await page.getByRole('dialog').getByLabel('New password').fill('second long password');
    await page.getByRole('dialog').getByRole('button', { name: 'Set password' }).click();
    await expect(page.getByRole('status')).toContainText(`New password set for ${name}`);
    await signIn(v.page, name, 'second long password');

    await row(page, name).getByRole('button', { name: 'Turn off' }).click();
    await expect(row(page, name)).toContainText('turned off');
    // They were signed out at once.
    await v.page.reload();
    await expect(v.page).toHaveURL(/\/login$/);
    await row(page, name).getByRole('button', { name: 'Turn on' }).click();
    await signIn(v.page, name, 'second long password');

    await row(page, name).getByRole('button', { name: `Remove ${name}` }).click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Remove' }).click();
    await expect(row(page, name)).toHaveCount(0);
    await v.close();
  });

  test('a group collects people, and they can be taken out again', async ({ page }) => {
    const p = project();
    const group = `team-${p}`;
    const member = `member2-${p}`;
    await signIn(page, 'marta');
    await page.goto('/access/groups');
    await page.getByRole('button', { name: 'Add group' }).click();
    await page.getByRole('dialog').getByLabel('Name').fill(group);
    await page.getByRole('dialog').getByRole('button', { name: 'Add' }).click();
    await expect(row(page, group)).toContainText('No members');

    await row(page, group).getByRole('button', { name: 'Add member' }).click();
    await page.getByRole('dialog').getByLabel('Person').selectOption({ label: member });
    await page.getByRole('dialog').getByRole('button', { name: 'Add' }).click();
    await expect(row(page, group)).toContainText('1 member');
    await expect(row(page, group).getByRole('button', { name: `Remove ${member} from ${group}` })).toBeVisible();

    await row(page, group).getByRole('button', { name: `Remove ${member} from ${group}` }).click();
    await expect(row(page, group)).toContainText('No members');

    await row(page, group).getByRole('button', { name: `Remove the group ${group}` }).click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Remove' }).click();
    await expect(row(page, group)).toHaveCount(0);
  });
});

test.describe('audit log and overview', () => {
  test('the audit log lists what administrators did, and the overview shows the people signed in', async ({ page }) => {
    await signIn(page, 'marta');
    await page.goto('/access/audit');
    const log = page.getByRole('region', { name: 'Audit log' });
    await expect(log).toContainText('admin.share.create');
    await expect(log).toContainText('login.password');
    await page.goto('/');
    await expect(page.getByText('Signed in now')).toBeVisible();
    await expect(page.getByRole('link', { name: 'Open audit log' })).toHaveAttribute('href', '/access/audit');
  });

  test('a member sees only their own activity and no count of people', async ({ page }) => {
    await signIn(page, 'luca');
    await expect(page.getByText('Space by share')).toBeVisible();
    await expect(page.getByText('Signed in now')).toHaveCount(0);
    await expect(page.getByRole('link', { name: 'Open audit log' })).toHaveCount(0);
    const items = await page.locator('.act p').allInnerTexts();
    expect(items.length).toBeGreaterThan(0);
    for (const t of items) expect(t, 'a sentence about luca, not a raw event name').toMatch(/^luca (signed in|could not|opened|uploaded|downloaded|created|moved|deleted|changed)/);
    await expect(page.getByText('marta')).toHaveCount(0);
  });
});
