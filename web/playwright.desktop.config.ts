import { defineConfig } from '@playwright/test';

// Drives the real desktop app: the program is started with the web view's
// remote debugging port open, and Playwright attaches to its window. Run with
// `npm run test:desktop` after building the app (see desktop/README.md).
export default defineConfig({
  testDir: 'e2e-desktop',
  outputDir: 'e2e-desktop/results',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 90_000,
  reporter: [['list']],
});
