import { createHash, createHmac, generateKeyPairSync } from 'node:crypto';
import { test as base, expect, type Browser, type Page } from '@playwright/test';

export { expect };
export const PASSWORD = 'correct horse battery staple';

/**
 * A test whose page fails it when the browser reports a content security
 * policy violation or an uncaught error: the page must run under the policy
 * the server sends, with no exception.
 */
export const test = base.extend({
  page: async ({ page }, use) => {
    const problems: string[] = [];
    page.on('console', (m) => {
      if (/Content Security Policy|violates the following/i.test(m.text())) problems.push(m.text());
    });
    page.on('pageerror', (e) => problems.push(`uncaught: ${e.message}`));
    await use(page);
    expect(problems, 'browser problems').toEqual([]);
  },
});

/** The project this test runs in, for names that must not clash between projects. */
export const project = (): string => base.info().project.name;

// The server locks an address out for 30 seconds after 5 wrong passwords or
// codes, and signing in correctly does not clear the address's count. Every
// test comes from the same address, so the whole run has a budget of wrong
// attempts. A test that makes one on purpose says so here, and one too many
// fails with a clear message instead of a mysterious lockout later.
const WRONG_ATTEMPTS_ALLOWED = 4;
let wrongAttempts = 0;
export function spendWrongAttempt(): void {
  if (++wrongAttempts > WRONG_ATTEMPTS_ALLOWED) {
    throw new Error(`More than ${WRONG_ATTEMPTS_ALLOWED} deliberate wrong attempts in one run: the server would lock the address out`);
  }
}

/** Opens the menu where the sidebar is a drawer, as on a phone; does nothing where it is always there. */
export async function openMenu(page: Page): Promise<void> {
  const button = page.getByRole('button', { name: 'Menu' });
  if (await button.isVisible()) await button.click();
}

/** Signs out the way a person does: through the menu on a phone. */
export async function signOut(page: Page): Promise<void> {
  await openMenu(page);
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page).toHaveURL(/\/login$/);
}

/**
 * Someone else at another computer: a browser with its own cookies, the same
 * size of screen as this project's. close() ends it and fails the test if it
 * saw a policy violation or an uncaught error.
 */
export async function visitor(browser: Browser): Promise<{ page: Page; close: () => Promise<void> }> {
  const use = base.info().project.use;
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    baseURL: use.baseURL,
    viewport: use.viewport ?? undefined,
    isMobile: use.isMobile,
    hasTouch: use.hasTouch,
  });
  const page = await context.newPage();
  const problems: string[] = [];
  page.on('console', (m) => {
    if (/Content Security Policy|violates the following/i.test(m.text())) problems.push(m.text());
  });
  page.on('pageerror', (e) => problems.push(`uncaught: ${e.message}`));
  return {
    page,
    close: async () => {
      await context.close();
      expect(problems, 'browser problems of the visitor').toEqual([]);
    },
  };
}

/** Signs in through the form, as a person would. */
export async function signIn(page: Page, name: string, password = PASSWORD): Promise<void> {
  await page.goto('/login');
  await page.getByLabel('Name').fill(name);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  const heading = page.getByRole('heading', { level: 1 });
  try {
    await expect(heading).not.toHaveText('Sign in', { timeout: 6000 });
  } catch {
    const said = (await page.getByRole('alert').allInnerTexts()).join(' | ');
    throw new Error(`Signing in as ${name} did not work. The page says: ${said || '(nothing)'}`);
  }
}

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** The 6 digit code an authenticator app shows for a base32 secret (RFC 6238). */
export function totp(secret: string, at = Date.now()): string {
  let bits = '';
  for (const ch of secret.replace(/[\s=]/g, '').toUpperCase()) bits += B32.indexOf(ch).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g)?.map((b) => parseInt(b, 2)) ?? []);
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 1000 / 30)));
  const h = createHmac('sha1', key).update(counter).digest();
  const o = (h[19] ?? 0) & 15;
  const n = (((h[o] ?? 0) & 0x7f) << 24) | (((h[o + 1] ?? 0) & 0xff) << 16) | (((h[o + 2] ?? 0) & 0xff) << 8) | ((h[o + 3] ?? 0) & 0xff);
  return String(n % 1_000_000).padStart(6, '0');
}

/** A new ed25519 key as OpenSSH shows it, with the fingerprint the server should report. */
export function sshKey(comment: string): { line: string; fingerprint: string } {
  const { publicKey } = generateKeyPairSync('ed25519');
  const raw = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
  const str = (b: Buffer) => Buffer.concat([Buffer.from([0, 0, 0, b.length]), b]);
  const blob = Buffer.concat([str(Buffer.from('ssh-ed25519')), str(raw)]);
  return {
    line: `ssh-ed25519 ${blob.toString('base64')} ${comment}`,
    fingerprint: 'SHA256:' + createHash('sha256').update(blob).digest('base64').replace(/=+$/, ''),
  };
}
