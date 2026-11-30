# PotatoDrive desktop

A window onto the PotatoDrive servers you choose, for Windows. It starts on a
small page that ships with the app, where you add and pick servers; once you
pick one, the window opens that server's own web interface. It can also run a
server on this computer, for you alone.

Built with Tauri 2. The picker page is in `../web/src/desktop/`, built as a
second entry of the web project so that it shares its styles and components.

## What it does and does not allow

- **Pages from a server cannot call the app.** `src-tauri/capabilities/picker.json`
  has no `remote` entry, on purpose. The tests check that a server's page is
  refused when it tries.
- **The window cannot leave the server you chose.** Anything else it is asked
  to open, including a new window, is refused (`src-tauri/src/nav.rs`).
- **A server's own certificate is trusted only after you have checked it.**
  When you add a server whose certificate this computer does not know, the app
  shows its fingerprint. If you trust it, the app keeps that fingerprint and
  accepts that one certificate for that server's address and nothing else
  (`src-tauri/src/pin.rs`). Any other certificate is refused, and there is no
  "continue anyway". The app never turns certificate checks off.
- **The server on this computer** listens on this computer only (port 18443),
  runs with your rights (it refuses to start if the app has administrator
  rights), and ends with the app, however the app ends. Its certificate is
  trusted because the app reads it from the server's own folder, not because of
  whatever answers on the port (`src-tauri/src/local.rs`).

Not done yet, and said so in the app where it matters: trusting a server's own
certificate on Linux, and running a server from the app on Linux. Both need
work on WebKitGTK and a Linux machine to try them on.

## Building

You need Rust (the Microsoft toolchain: `rustup default stable-msvc`, or set
`RUSTUP_TOOLCHAIN=stable-x86_64-pc-windows-msvc`), Node, Go, and the
Microsoft C++ build tools with a Windows SDK.

```
npm install
npm run bundle          # the installer: src-tauri/target/release/bundle/nsis/
```

`npm run bundle` builds the web interface the server shows, the server program,
the picker, the app, and a per-user installer (no administrator rights needed)
that puts the server program next to the app.

For a build to try, without an installer:

```
npx tauri build --debug --no-bundle
```

## Tests

```
cargo test                      # in src-tauri
cd ../web && npm run test:desktop
```

`npm run test:desktop` starts the real app with the web view's debugging port
open and drives its window with Playwright, against real servers started for
the purpose. Build the debug app first (the command above). Set `PD_APP_EXE`
to run the same tests against an installed copy.

The app keeps its list of servers and its local server in
`%APPDATA%\io.github.mrdragon1-code.potatodrive`. Setting
`POTATODRIVE_DESKTOP_DATA` to a folder keeps all of it, the web view's profile
included, in that folder instead: that is how the tests stay out of your own
data, and how a portable copy would work.
