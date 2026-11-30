import { test, signIn, openMenu, visitor } from './support';

// Pictures of every screen in both themes, for looking at, not for asserting.
// Run with PD_SHOTS=1; they land in e2e/shots.
test.skip(!process.env.PD_SHOTS, 'set PD_SHOTS=1 to take pictures');

for (const scheme of ['light', 'dark'] as const) {
  test(`screens in the ${scheme} theme`, async ({ page, browser }, info) => {
    await page.emulateMedia({ colorScheme: scheme });
    const shot = async (name: string, from = page) => {
      await from.waitForTimeout(450); // dialogs and sheets slide in
      await from.screenshot({ path: `e2e/shots/${info.project.name}-${scheme}-${name}.png` });
    };

    await page.goto('/login');
    await shot('login');

    await signIn(page, 'marta');
    await page.getByText('Space by share').waitFor();
    await shot('overview');

    await page.goto('/files/docs/reports');
    await page.getByRole('row').nth(1).waitFor();
    await shot('files');

    await page.getByRole('checkbox', { name: 'Select q3-report.pdf' }).click();
    await page.getByRole('checkbox', { name: 'Select budget-2026.xlsx' }).click();
    await shot('files-selected');

    await page.getByRole('checkbox', { name: 'Select budget-2026.xlsx' }).click();
    await page.getByRole('button', { name: 'Share link' }).click();
    await page.getByRole('dialog').waitFor();
    await shot('share-sheet');
    await page.keyboard.press('Escape');

    await page.getByRole('button', { name: 'Delete' }).click();
    await shot('delete-dialog');
    await page.keyboard.press('Escape');

    await page.goto('/security');
    await page.getByRole('heading', { name: 'Security' }).waitFor();
    await shot('security');

    await page.goto('/access/shares');
    await page.getByRole('heading', { name: 'docs', level: 2 }).waitFor();
    await shot('access');
    await page.goto('/access/people');
    await page.getByRole('region', { name: 'People' }).waitFor();
    await shot('people');
    await page.goto('/access/audit');
    await page.getByRole('region', { name: 'Audit log' }).waitFor();
    await shot('audit');

    await openMenu(page);
    await shot('menu');

    const res = await page.request.post('/api/shares/docs/links', { data: { path: 'reports', kind: 'download', expiresInHours: 24 } });
    const token = ((await res.json()) as { token: string }).token;
    const v = await visitor(browser);
    await v.page.emulateMedia({ colorScheme: scheme });
    await v.page.goto(`/s/${token}`);
    await v.page.getByRole('heading', { name: 'reports' }).waitFor();
    await shot('public-folder', v.page);
    await v.close();
  });
}
