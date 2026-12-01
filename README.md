# PotatoDrive

A self-hosted file server for a household, a small team or a home lab. It
publishes folders that already exist on a Windows or Linux machine, and people
reach them in three ways:

- **in a browser**, over HTTPS: browse, upload (resumable), download, share a
  link;
- **with SFTP**, over SSH, with keys only;
- **as a network drive**, over WebDAV, from Windows Explorer or Linux.

One program, `potatod`, does all of it, with its web interface built in. A
desktop app for Windows opens your servers in a window of its own and can run
a server on your computer for you alone.

It is new code, written for this, in Go. It borrows ideas from Nextcloud
(the web interface, links to share) and Samba (shares, users, groups, rules),
not code. Licence: AGPL-3.0.

## Status

Version 0.1, not released yet. What is built and tested, and on what, is in
[docs/security.md](docs/security.md#what-has-been-tested). In short: the
server and its web interface are tested on Windows and Linux, the Linux
service under its systemd sandbox; the desktop app on Windows only.

## Start a server

Get `potatod` for your system from the releases page (or build it, below), then:

```
potatod useradd -name you -admin          # asks for a password
potatod shareadd -name photos -path /srv/photos
potatod grant -share photos -user you -level admin
potatod serve -domain nas.local
```

`serve` prints the address, and the fingerprint of the certificate it made for
itself. Open `https://nas.local:8443`, compare the fingerprint the browser shows
with the printed one, and sign in.

Where things go:

| | Windows | Linux |
|---|---|---|
| Data (database, keys, certificate) | `%ProgramData%\PotatoDrive` | `/var/lib/potatodrive` |
| Web and WebDAV | port 8443 | port 8443 |
| SFTP | port 2222 | port 2222 |

Change them with `-data`, `-listen` and `-sftp-listen` (`-sftp-listen=` turns
SFTP off). `potatod help` lists every command; `potatod <command> -h` lists the
options of one.

The server is meant for your own network or a VPN. To reach it from the
internet, give it a real certificate with `-cert` and `-key` and read
[docs/security.md](docs/security.md) first.

On Windows, run it as a service, from a terminal opened as administrator:

```
potatod service install -domain nas.local     # same options as serve
potatod service status                        # also: start, stop, uninstall
```

The service runs as its own low-privilege account, `NT SERVICE\PotatoDrive`,
from a copy in `%ProgramFiles%\PotatoDrive`, and starts with Windows. That
account can open only what it is given: installing the service gives it each
share's folder and each `-share-root`, `potatod shareadd` gives it new shares,
and `potatod service uninstall` takes all of that back (the data is kept). Its
log is `potatod.log` in the data folder.

On Linux, `packaging/systemd/potatod.service` runs it as a locked-down service.
Add `-landlock` to have the kernel confine it to its own folders as well (Linux
5.19 or newer; see [docs/security.md](docs/security.md#on-linux)).

### Shares and rules

A share is an existing folder, given a name. Nobody can see it until a rule
lets them: `read`, `write` or `admin`, for a person or a group. A `-deny` rule
wins over any allow. Administrators of the server do not see files by being
administrators; they need a rule like everyone else.

Shares can also be created from the web interface, but only below the folders
named with `-share-root` when the server starts.

### Signing in

Password, then optionally an authenticator app (with recovery codes) or a
passkey. SFTP takes SSH keys only, added in the web interface or with
`potatod sshkey-add`. WebDAV takes your user name and an app token made in the
web interface (Security, *Connect a drive*); never your password.

### Connect a drive

- **Windows**: in Explorer, *Map network drive*, `https://nas.local:8443/dav/`.
  Windows needs to trust the server's certificate first.
- **Linux**: `davfs2` or your file manager's "Connect to server" with
  `davs://nas.local:8443/dav/`.

The web interface has the exact steps under Security, *Connect a drive*.

### Check the audit trail

Every sign-in, change of rules and shared link is logged in a chain that cannot
be edited without it showing:

```
potatod audit-verify
```

## The desktop app

Windows, per user, no administrator rights needed. See
[desktop/README.md](desktop/README.md).

## Build it

You need Go 1.27 and Node 26.

```
cd web && npm ci && npm run build && cd ..
go build ./cmd/potatod
```

Release builds for every system, with their SHA-256 sums:

```
node scripts/release.mjs 0.1.0      # into dist/
```

They are reproducible: the same commit with the same Go gives the same bytes,
so you can rebuild a release and compare the sums.

Tests: `go test ./...`; the browser tests are in `web/` (`npm run test:e2e`),
the desktop ones too (`npm run test:desktop`).
