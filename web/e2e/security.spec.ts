import { expect, test, signIn, signOut, openMenu, project, spendWrongAttempt, totp, sshKey, PASSWORD } from './support';

const row = (page: import('@playwright/test').Page, text: string) => page.locator('.srow').filter({ hasText: text });

test.describe('password', () => {
  test('mistakes are explained, then the new password works and the old one does not', async ({ page, isMobile }) => {
    const name = `pw-${project()}`;
    const next = 'a different long password';
    await signIn(page, name);
    await page.goto('/security');
    await page.getByRole('button', { name: 'Change password' }).click();
    const dialog = page.getByRole('dialog');

    await dialog.getByLabel('Current password').fill(PASSWORD);
    await dialog.getByLabel('New password', { exact: true }).fill(next);
    await dialog.getByLabel('New password again').fill('something else entirely');
    await dialog.getByRole('button', { name: 'Change password' }).click();
    await expect(dialog.getByRole('alert')).toContainText('not the same');

    await dialog.getByLabel('New password again').fill(next);
    await dialog.getByLabel('New password', { exact: true }).fill('too short');
    await dialog.getByLabel('New password again').fill('too short');
    await dialog.getByRole('button', { name: 'Change password' }).click();
    await expect(dialog.getByRole('alert')).toContainText('at least 12 characters');

    await dialog.getByLabel('New password', { exact: true }).fill(next);
    await dialog.getByLabel('New password again').fill(next);
    await dialog.getByRole('button', { name: 'Change password' }).click();
    await expect(page.getByRole('status')).toContainText('Password changed');
    await expect(page.getByRole('dialog')).toHaveCount(0);

    await signOut(page);
    if (!isMobile) {
      // A wrong password is tried once in the whole run (see spendWrongAttempt).
      spendWrongAttempt();
      await page.getByLabel('Name').fill(name);
      await page.getByLabel('Password').fill(PASSWORD);
      await page.getByRole('button', { name: 'Sign in', exact: true }).click();
      await expect(page.getByRole('alert')).toContainText('not right');
    }
    await signIn(page, name, next);
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Overview');
  });
});

test.describe('authenticator app', () => {
  test('turning it on, signing in with a code, using a recovery code, turning it off', async ({ page, isMobile }) => {
    const name = `totp-${project()}`;
    await signIn(page, name);
    await page.goto('/security');
    const section = page.getByRole('region', { name: 'Authenticator app' });
    await expect(section).toContainText('Off');
    await page.getByRole('button', { name: 'Turn on' }).click();

    const sheet = page.getByRole('dialog');
    await expect(sheet.getByRole('img', { name: 'QR code for your authenticator app' })).toBeVisible();
    const secret = (await sheet.locator('.copybox code').innerText()).replace(/\s/g, '');
    expect(secret).toMatch(/^[A-Z2-7]{16,}$/);
    await sheet.getByLabel('Code from the app').fill(totp(secret));
    await sheet.getByRole('button', { name: 'Turn on' }).click();

    await expect(sheet.getByRole('heading', { name: 'Keep your recovery codes' })).toBeVisible();
    const codes = await sheet.getByRole('list', { name: 'Recovery codes' }).getByRole('listitem').allInnerTexts();
    expect(codes).toHaveLength(10);
    // The button that was pressed is gone; focus moves to the one that ends the step.
    await expect(sheet.getByRole('button', { name: 'I have saved them' })).toBeFocused();
    // Shown once: Escape must not close the sheet; only the button does.
    await page.keyboard.press('Escape');
    await expect(sheet.getByRole('heading', { name: 'Keep your recovery codes' })).toBeVisible();
    await expect(sheet.getByRole('button', { name: 'Close' })).toHaveCount(0);
    await sheet.getByRole('button', { name: 'I have saved them' }).click();
    await expect(section).toContainText('10 recovery codes left');

    await signOut(page);
    await page.getByLabel('Name').fill(name);
    await page.getByLabel('Password').fill(PASSWORD);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(page.getByLabel('Code')).toBeVisible();
    await expect(page).toHaveURL(/\/login$/);
    if (!isMobile) {
      spendWrongAttempt();
      await page.getByLabel('Code').fill('000000');
      await page.getByRole('button', { name: 'Verify and sign in' }).click();
      await expect(page.getByRole('alert')).toContainText('not right');
    }
    await page.getByLabel('Code').fill(codes[0] ?? '');
    await page.getByRole('button', { name: 'Verify and sign in' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Overview');

    await page.goto('/security');
    await expect(section).toContainText('9 recovery codes left');
    await page.getByRole('button', { name: 'Turn off' }).click();
    await page.getByRole('dialog').getByLabel('Your password').fill(PASSWORD);
    await page.getByRole('dialog').getByRole('button', { name: 'Turn off' }).click();
    await expect(section).toContainText('Off');
  });
});

test.describe('passkeys', () => {
  test('add one, sign in with it, remove it', async ({ page, browserName }) => {
    test.skip(browserName !== 'chromium', 'uses the Chromium virtual authenticator');
    const name = `passkey-${project()}`;
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
    });

    await signIn(page, name);
    await page.goto('/security');
    await page.getByRole('button', { name: 'Add passkey' }).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel('What to call it').fill('e2e authenticator');
    await dialog.getByLabel('Your password').fill(PASSWORD);
    await dialog.getByRole('button', { name: 'Continue' }).click();
    await expect(page.getByRole('status')).toContainText('Passkey added');
    await expect(row(page, 'e2e authenticator')).toBeVisible();

    await signOut(page);
    await page.getByRole('button', { name: 'Sign in with a passkey' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Overview');
    await openMenu(page);
    await expect(page.locator('.me .who b')).toHaveText(name);
    await page.keyboard.press('Escape');

    await page.goto('/security');
    await page.getByRole('button', { name: 'Remove e2e authenticator' }).click();
    await page.getByRole('dialog').getByLabel('Your password').fill(PASSWORD);
    await page.getByRole('dialog').getByRole('button', { name: 'Remove' }).click();
    await expect(row(page, 'e2e authenticator')).toHaveCount(0);
  });
});

test.describe('keys, tokens and drives', () => {
  test('an SSH key is added with the fingerprint the server computes, and removed', async ({ page }) => {
    const name = `key-${project()}`;
    const key = sshKey('e2e');
    await signIn(page, name);
    await page.goto('/security');
    await page.getByRole('button', { name: 'Add key' }).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel('What to call it').fill('e2e key');
    await dialog.getByLabel('Public key').fill(key.line);
    await dialog.getByLabel('Your password').fill(PASSWORD);
    await dialog.getByRole('button', { name: 'Add key' }).click();
    await expect(row(page, 'e2e key')).toContainText(key.fingerprint);

    await page.getByRole('button', { name: 'Remove e2e key' }).click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Remove' }).click();
    await expect(row(page, 'e2e key')).toHaveCount(0);
  });

  test('an app token opens WebDAV until it is revoked', async ({ page, request, isMobile }) => {
    const name = `key-${project()}`;
    await signIn(page, name);
    await page.goto('/security');
    await page.getByRole('button', { name: 'Create token' }).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel('What to call it').fill('e2e drive');
    await dialog.getByLabel('Your password').fill(PASSWORD);
    await dialog.getByRole('button', { name: 'Create token' }).click();
    const token = await page.getByRole('alertdialog').locator('.copybox code').innerText();
    expect(token.length).toBeGreaterThanOrEqual(32);
    // The form that asked for the token gave way to the dialog that shows it:
    // focus belongs to that dialog, not to the button behind it.
    await expect(page.getByRole('alertdialog').getByRole('button', { name: 'I have copied it' })).toBeFocused();
    // Shown once: Escape and a click outside must not throw it away.
    await page.keyboard.press('Escape');
    await page.locator('.dialog-wrap .scrim').click({ position: { x: 4, y: 4 } });
    await expect(page.getByRole('alertdialog')).toBeVisible();
    await expect(page.getByRole('alertdialog').getByRole('button', { name: 'Cancel' })).toHaveCount(0);

    const auth = 'Basic ' + Buffer.from(`${name}:${token}`).toString('base64');
    const propfind = () => request.fetch('/dav/', { method: 'PROPFIND', headers: { Depth: '0', Authorization: auth } });
    expect((await propfind()).status()).toBe(207);
    await page.getByRole('alertdialog').getByRole('button', { name: 'I have copied it' }).click();

    await row(page, 'e2e drive').getByRole('button', { name: 'Revoke' }).click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Revoke' }).click();
    await expect(row(page, 'e2e drive')).toHaveCount(0);
    if (!isMobile) {
      // A refused token counts as a wrong attempt for the address (see spendWrongAttempt).
      spendWrongAttempt();
      expect((await propfind()).status()).toBe(401);
    }
  });

  test('the drive tabs show a command for each way in, and move with the arrow keys', async ({ page, isMobile }) => {
    const name = `member-${project()}`;
    await signIn(page, name);
    await page.goto('/security');
    const host = new URL(page.url()).host;
    const command = page.locator('.code code');
    await expect(command).toHaveText(`net use P: https://${host}/dav/ /user:${name} *`);
    await expect(page.getByText('With a self-signed certificate')).toBeVisible();

    if (!isMobile) {
      await page.getByRole('tab', { name: 'Windows' }).focus();
      await page.keyboard.press('ArrowRight');
      await expect(page.getByRole('tab', { name: 'Linux' })).toBeFocused();
      await expect(command).toContainText('mount -t davfs');
      await page.keyboard.press('ArrowRight');
      await expect(page.getByText('SFTP is not turned on for this server')).toBeVisible();
    } else {
      await page.getByRole('tab', { name: 'SFTP' }).click();
      await expect(page.getByText('SFTP is not turned on for this server')).toBeVisible();
    }
  });
});
