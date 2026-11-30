import { defineConfig } from '@playwright/test';

const port = Number(process.env.PD_E2E_PORT ?? 18444);

export default defineConfig({
  testDir: 'e2e',
  outputDir: 'e2e/results',
  fullyParallel: false,
  workers: 1,
  reporter: [['list']],
  use: {
    baseURL: `https://localhost:${port}`,
    ignoreHTTPSErrors: true,
    launchOptions: process.env.PD_CHROMIUM ? { executablePath: process.env.PD_CHROMIUM } : {},
    trace: 'retain-on-failure',
  },
  webServer: {
    command: 'node e2e/server.mjs',
    url: `https://localhost:${port}/api/server`,
    ignoreHTTPSErrors: true,
    reuseExistingServer: false,
    timeout: 240_000,
    stdout: 'pipe',
    stderr: 'pipe',
  },
  projects: [
    { name: 'desktop', use: { viewport: { width: 1440, height: 900 } } },
    { name: 'phone', use: { viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true } },
  ],
});
