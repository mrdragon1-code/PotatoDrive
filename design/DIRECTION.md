# PotatoDrive: design direction

Written for approval before any screen of the real interface is built (M5 to M6).
Method: the unslop skill by Damir Sokolovsky (CC BY 4.0). The direction comes from
what the product does, not from what is trending.

## The five lines

- **Product.** A small file server you run yourself, on a home PC, a homelab or a
  VPS, that publishes folders from your own disk over the web, SFTP and WebDAV to
  the people you choose.
- **Character.** Calm, exact, a little warm.
- **World.** A root cellar and its shelves: labelled crates, ledgers, dry earth.
  Things are kept, counted and findable. The surfaces stay neutral graphite, so
  people can look at them for hours; the world shows in one earthen accent and in
  the colours that stand for shares.
- **Moments.** One rich thing per screen, and only where the product has something
  to show.
  - Overview: the **storage map**, every share a block whose area is its bytes and
    whose colour is that share's colour everywhere in the app.
  - Sign in: the **server card**, the address, the open services and the
    certificate fingerprint a person needs to compare the first time they connect to
    a self-signed server.
  - Files: no moment. Quiet chrome, the list is the content.
- **Signature.** The **doors**: three small status dots for web, SSH and WebDAV with
  their ports in mono, always visible in the sidebar and on the sign-in card. They
  answer "is my server listening, and on what" at a glance. Used nowhere else.

## Decisions

| Topic | Choice | Why |
| --- | --- | --- |
| Surfaces | Graphite ramp, dark and light | Apps are read for hours; colour belongs to content |
| Accent | Ochre, `#d8a25e` on dark, `#8a5a1f` on light | From the world; 4.5:1 or better on every surface it sits on; used only for selection, focus, progress and one key figure |
| Share colours | clay, slate, beet, moss, ochre | Each means one share, in the map, sidebar and access screen |
| Type | System fonts: Segoe UI Variable, then the platform UI font; Cascadia Mono for figures | The interface is served from one binary under a CSP that allows only its own files, and has to work offline on a LAN. System fonts cost nothing and look native on Windows and Linux |
| Weights and sizes | 400 and 500; 12, 13, 14, 20, 28, 32 | Hierarchy from size and colour, not weight |
| Spacing | 4px grid; rows 40, sidebar rows 32 | |
| Radius | 6 small, 8 to 10 controls, 16 cards | Nested radius is outer minus padding |
| Icons | lucide-style, 18px, stroke 1.5, muted colour | One set, one stroke |
| Motion | `cubic-bezier(0.22, 1, 0.36, 1)`; 140ms feedback, 320ms sheets; colour, background, border, opacity and transform only; off under reduced motion | |
| Language | English only for now (decided by the user) | Strings stay in one place, so a language can be added later without touching the screens |
| Responsive | Works from 375px: sidebar becomes a top bar, tables lose columns before they scroll, sheets go full width, touch rows are 48 tall | |

## What is deliberately absent

Gradients, glows, glass, coloured shadows, emoji, uppercase tracked labels, pulsing
elements, "New" badges, greeting headlines, decorative illustrations, stat-card
sparklines. Copy is sentence case, verb-first on buttons, without exclamation marks
or trailing periods on short strings, and says what happens when something fails.

## Screens in the proposal

1. Sign in (with the server card)
2. Overview (storage map, three numbers, recent activity from the audit log)
3. Files (list, selection bar, resumable upload progress)
4. Share link (slide-over over Files)
5. Security (password, passkeys, authenticator app, SSH keys, connect a drive)
6. Access (split pane: shares, and who may do what in the selected one)

Open `proposal.html` in a browser. Tabs along the top switch screens; the
button on the right switches dark and light. `proposal.css` holds the tokens
and components, and is meant to be reused by the real interface.

## Checked

- **Contrast.** Every text and surface pair, in both themes, was computed against
  the 4.5:1 line. Three starting values of the skill fell just under it on
  surfaces where they actually appear, so they were nudged: muted text on dark
  `#85858b` to `#8c8c92` (4.28 to 4.69 on a raised row), negative on dark
  `#e5484d` to `#ee5a5f` (4.49 to 5.24 on a card), muted text on light `#737373`
  to `#686868` (4.31 to 5.07 on the sidebar). The share colours carry dark text at
  4.8:1 or better.
- **Rendering.** Real Chromium renders at 1440 px in both themes and at 390 px.
  That found and fixed a class name clash that broke two buttons, stat cards that
  did not line up, a table header with a column its rows hide, and a title that
  slid under the fixed bars when jumping to a screen.
- **Touch and keyboard.** Visible focus ring on every control, 48 px rows and 44 px
  buttons on coarse pointers, row actions always shown where there is no hover,
  motion switched off under `prefers-reduced-motion`.
- **Not decided here.** Real logo artwork (the mark is a plain solid oval) and an
  empty state for a server with no shares yet.
