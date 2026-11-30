# PotatoDrive web interface

Svelte 5 and TypeScript, built by Vite into `../internal/webui/dist`, which the
Go program embeds. One binary serves the API and the interface.

```
npm ci            install, at the exact versions in package-lock.json
npm run check     type-check (svelte-check)
npm run build     build into ../internal/webui/dist, then check the size budget
npm run dev       Vite dev server; /api and /dav go to https://127.0.0.1:8443
npm run test:e2e  browser tests against a real server (see below)
```

## Rules the page lives by

The server sends `Content-Security-Policy: default-src 'self'; style-src 'self'`.
So: no inline scripts, no `style="..."` attributes in markup (use classes, or
Svelte's `style:` directive, which sets styles through the CSSOM), no external
fonts or images. Every test fails if the browser reports a policy violation or an
uncaught error.

The design lives in `../design/` (direction, tokens, mock-ups). `src/app.css`
carries its tokens and components. The theme follows the system with
`light-dark()`; the button in the sidebar cycles system, light, dark.

Size budget (`scripts/check-budget.mjs`, gzip): 70 KB of JavaScript and 12 KB of
CSS on first load, 20 KB for each chunk loaded later (the QR code encoder is one).

## Browser tests

`npm run test:e2e` builds the interface and the program, creates a data folder in
`e2e/.data` with users, shares and files (through the `potatod` command line, as an
administrator would), starts the server, and drives it with Chromium in two sizes:
a desktop and a phone. It needs Go and a Chromium that Playwright can find
(`npx playwright install chromium`, or set `PD_CHROMIUM` to a browser's path).

- `files`, `security`, `access`, `public`: what people do, including a resumable
  upload cut off by a dropped connection, a passkey (Chromium's virtual
  authenticator), an authenticator app (the test computes the code itself), and
  an app token opening WebDAV until it is revoked.
- `a11y`: axe against WCAG 2.0 and 2.1, levels A and AA, for each screen, dialog
  and sheet, in the light and the dark theme.
- `shots`: pictures of every screen for looking at; `PD_SHOTS=1 npm run test:e2e -- e2e/shots.spec.ts`,
  written to `e2e/shots`.

All tests share one address, and the server locks an address out after five wrong
passwords. Deliberate wrong attempts are counted in `e2e/support.ts`
(`spendWrongAttempt`); the run has a budget of four.
