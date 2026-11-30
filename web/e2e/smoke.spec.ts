import { expect, test, signIn, openMenu } from './support';

test('the sign-in page describes the server', async ({ page }) => {
  await page.goto('/');
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await expect(page.getByText('HTTPS with TLS 1.3')).toBeVisible();
  await expect(page.getByText('Self-signed')).toBeVisible();
});

test('a member signs in and lands on the overview', async ({ page }) => {
  await signIn(page, 'marta');
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
  await expect(page.getByText('Space by share')).toBeVisible();
});

test('the theme button cycles system, light and dark, and the choice is kept', async ({ page }) => {
  await signIn(page, 'marta');
  await openMenu(page);
  const html = page.locator('html');
  await expect(html).not.toHaveAttribute('data-theme', /.+/);
  await page.getByRole('button', { name: 'Theme: system' }).click();
  await expect(html).toHaveAttribute('data-theme', 'light');
  await page.getByRole('button', { name: 'Theme: light' }).click();
  await expect(html).toHaveAttribute('data-theme', 'dark');
  await page.reload();
  await expect(html).toHaveAttribute('data-theme', 'dark');
  await openMenu(page);
  await page.getByRole('button', { name: 'Theme: dark' }).click();
  await expect(html).not.toHaveAttribute('data-theme', /.+/);
});

test('an address with no page says so, and a session that ended asks to sign in again', async ({ page }) => {
  await signIn(page, 'marta');
  await page.goto('/nowhere/at/all');
  await expect(page.getByRole('heading', { name: 'Nothing here' })).toBeVisible();
  await page.context().clearCookies();
  await page.goto('/files/docs');
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel('Name').fill('marta');
  await page.getByLabel('Password').fill('correct horse battery staple');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  // Back where it was going.
  await expect(page).toHaveURL(/\/files\/docs$/);
});
