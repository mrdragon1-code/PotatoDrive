# Security

What PotatoDrive protects, how, and what has been tested. To report a
weakness, open a private advisory on GitHub (Security, *Report a
vulnerability*) rather than a public issue.

## Who it is for

A server for people who know each other: a household, a small team, a home
lab. It is meant to sit on your own network or behind a VPN. It can face the
internet with a real certificate, but nothing in it has been tested by anyone
outside the project yet.

## Files

- **One way to the disk.** Every surface (web, SFTP, WebDAV) reaches files
  through the same layer, built on Go's `os.Root`. A name cannot lead outside
  the share: not with `..`, absolute paths, links, junctions, Windows device
  names such as `CON`, or alternate data streams (`file:stream`). Links inside
  a share are refused rather than followed.
- **Rules, not accounts of the system.** The server runs as one account of its
  own; who may do what is decided by its rules (read, write, admin, for people
  and groups, where a deny wins). Being an administrator of the server gives
  no access to files.
- **Uploads never leave half a file.** They are written aside and moved into
  place when complete; an overwrite keeps the old file until then.

## Signing in

- Passwords are hashed with Argon2id, above the parameters OWASP recommends.
- A second factor: an authenticator app (with one-time recovery codes) or a
  passkey. Secrets of the authenticator app are encrypted in the database.
- Wrong attempts are counted per address and per person: after five, the
  account and the address wait 30 seconds, then twice as long each time.
- SFTP accepts SSH keys only, and only the file transfer service: no shell, no
  commands, no forwarding.
- WebDAV accepts app tokens only, each one revocable, never the password.
- A shared link carries a 256-bit token, kept only as a hash; it can have an
  expiry, a password and a download limit.

## The web

- TLS 1.3 only. Without a certificate of yours, the server makes its own and
  prints its fingerprint, to compare the first time you connect.
- The session cookie is `__Host-`, `HttpOnly`, `Secure` and `SameSite=Strict`;
  requests from other sites are refused.
- The pages allow no inline script or style (`default-src 'self'`).
- Files are downloaded as attachments, never shown as pages of the site.

## The audit trail

Sign-ins, refusals, rule changes, links and administration are recorded in a
chain keyed with HMAC: removing or changing an entry breaks it, and
`potatod audit-verify` says where.

## On Linux

`packaging/systemd/potatod.service` runs the server as its own user with no
capabilities, `NoNewPrivileges`, a read-only system (`ProtectSystem=strict`),
no access to `/home`, a system call filter (`@system-service`), and only the
address families it needs. Shares outside `/srv/potatodrive` need a drop-in,
explained in the unit.

With `potatod serve -landlock`, the kernel also confines the program itself
(Landlock): it can then reach only its data folder, the shares it has when it
starts and the `-share-root` folders, and read the time zone database. It
makes no connections of its own, so it does not need the files that say how
names resolve. Everything else is refused, reading included, even
if a bug let someone steer the program. It needs Linux 5.19 or newer, and the
server refuses to start rather than run without it. It is off by default for
now. A share added from the command line while the server runs, in a folder it
was not given, can be read only after a restart.

System calls are filtered by systemd (`SystemCallFilter=@system-service`),
not by the program.

## On Windows

The data folder is given an access list of its own, not inherited from
`ProgramData` (which every local user can read): only the account that runs
the server, `SYSTEM` and the Administrators group.

`potatod service install` runs the server as a Windows service under
`NT SERVICE\PotatoDrive`, a virtual account with few rights that exists only
while the service is installed. The program it starts is a copy in
`%ProgramFiles%\PotatoDrive`, where only administrators can write, so nobody
else can swap it. The account is given Modify (not the right to change
permissions) on each share's folder and each `-share-root`, nothing else, and
uninstalling takes exactly those entries back.

Windows has nothing like Landlock: a bug that let someone steer the service
would reach whatever that account can reach, which includes what the
`Users` and `Authenticated Users` groups may read on the machine.

## The desktop app

- A server's pages run in the app's window with no way to call the app.
- The window goes only to the server you chose.
- A server's own certificate is accepted only after you have compared its
  fingerprint, and from then on only that certificate for that address. There
  is no "continue anyway".
- The server it can run for you listens on this computer only, never runs with
  administrator rights, and stops with the app.

Details: [desktop/README.md](../desktop/README.md).

## What has been tested

Tested on Windows 11:

- The server's Go tests, including the path confinement matrix (links,
  junctions, device names, data streams); the link tests run with the
  privilege to make links.
- Fuzzing of the path confinement: about 82,000 runs found nothing; a
  deliberately broken version is caught at once.
- `govulncheck` and `gosec`: clean, for Linux and Windows builds.
- 94 browser tests of the web interface, on a desktop and a phone size,
  including accessibility checks in light and dark.
- A real Windows drive mapped to `/dav/`: reading, writing, renaming, a
  read-only person refused and the refusal logged.
- SFTP with OpenSSH's `sftp`.
- The desktop app, driven through its real window: 18 tests, and 21 tests of
  its code. Breaking the certificate check, the navigation rule or the frame
  rule each makes its own test fail.
- Release builds give the same bytes twice on the same machine.

Tested on Windows in the project's CI on every push: the service installed
for real, with shared folders closed to everyone but administrators. It
serves and accepts files, runs as `NT SERVICE\PotatoDrive` from Program
Files, its data folder admits only the right accounts, a share added while it
runs works at once, and uninstalling leaves no service, permission or program
behind. With the granting of folders broken on purpose, the check fails.

Tested on Linux (Ubuntu, in the project's CI on every push):

- All the server's Go tests, with the race detector, including links that
  point outside a share, named pipes and the private data folder.
- The fuzzing of the path confinement, with links outside the share.
- The browser tests of the web interface.
- The server running under `packaging/systemd/potatod.service`: it answers,
  signs people in, reads and writes files, and runs with no capabilities,
  `NoNewPrivs`, a system call filter, a read-only `/etc` and no `/home`.
- The same service with `-landlock`: everything above still works, moving
  files between folders included, and a folder it was not given cannot be
  read. Breaking the confinement on purpose (no rules applied, or no right to
  move between folders) makes both the tests and this check fail.

Not tested yet:

- `davfs2` and other Linux WebDAV clients; SFTP clients other than OpenSSH.
- The desktop app's installer, its tray menu, and passkeys or downloads inside
  its window.
- Rebuilding a release on another machine and comparing the sums.
- Any review by someone outside the project.
