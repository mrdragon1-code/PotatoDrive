<script lang="ts">
  import Icon from '../components/Icon.svelte';
  import IconButton from '../components/IconButton.svelte';
  import FormDialog from '../components/FormDialog.svelte';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import TotpSheet from '../components/TotpSheet.svelte';
  import { api, type Credential, type Passkey } from '../lib/api';
  import { session } from '../lib/session.svelte';
  import { createPasskey, passkeyProblem, passkeysSupported } from '../lib/webauthn';
  import { formatDate, relativeTime } from '../lib/format';
  import { toast } from '../lib/toast.svelte';
  import { copyText } from '../lib/clipboard';

  let passkeys = $state<Passkey[] | null>(null);
  let totp = $state<{ enabled: boolean; recoveryCodesLeft: number } | null>(null);
  let keys = $state<Credential[] | null>(null);
  let tokens = $state<Credential[] | null>(null);
  let loadError = $state('');

  type Dialog =
    | { kind: 'password' }
    | { kind: 'addPasskey' }
    | { kind: 'deletePasskey'; item: Passkey }
    | { kind: 'totpOff' }
    | { kind: 'addKey' }
    | { kind: 'deleteKey'; item: Credential }
    | { kind: 'newToken' }
    | { kind: 'token'; value: string }
    | { kind: 'revokeToken'; item: Credential };
  let dialog = $state<Dialog | null>(null);
  let showTotp = $state(false);
  let tab = $state<'windows' | 'linux' | 'sftp'>('windows');

  const server = $derived(session.server);
  const canPasskey = $derived(!!server?.passkeys && passkeysSupported());
  const user = $derived(session.user?.name ?? 'you');

  async function loadPasskeys() {
    passkeys = await api.passkeys();
  }
  async function loadTotp() {
    totp = await api.totpStatus();
  }
  async function loadKeys() {
    keys = await api.sshKeys();
  }
  async function loadTokens() {
    tokens = await api.appTokens();
  }

  $effect(() => {
    Promise.all([loadPasskeys(), loadTotp(), loadKeys(), loadTokens()]).catch((e: unknown) => {
      loadError = e instanceof Error ? e.message : 'Something went wrong. Try again';
    });
  });

  const when = (c: { createdAt: string; lastUsedAt: string | null }): string =>
    `Added ${formatDate(c.createdAt)} · ${c.lastUsedAt ? `used ${relativeTime(c.lastUsedAt)}` : 'never used'}`;

  // ---- password ----
  async function closeDialog() {
    dialog = null;
  }

  async function changePassword(v: Record<string, string>) {
    if (v['next'] !== v['repeat']) throw new Error('The two new passwords are not the same');
    await api.changePassword(v['current'] ?? '', v['next'] ?? '');
    dialog = null;
    toast('Password changed. Your other sessions were signed out');
  }

  // ---- passkeys ----
  async function addPasskey(v: Record<string, string>) {
    const begun = await api.passkeyBegin(v['password'] ?? '');
    let response: unknown;
    try {
      response = await createPasskey(begun.options);
    } catch (e) {
      throw new Error(passkeyProblem(e));
    }
    await api.passkeyFinish(begun.ceremony, v['name'] ?? '', response);
    dialog = null;
    toast('Passkey added');
    await loadPasskeys();
  }
  async function deletePasskey(p: Passkey, v: Record<string, string>) {
    await api.passkeyDelete(p.id, v['password'] ?? '');
    dialog = null;
    toast(`Removed “${p.name}”`);
    await loadPasskeys();
  }

  // ---- authenticator app ----
  async function totpOff(v: Record<string, string>) {
    await api.totpDisable(v['password'] ?? '');
    dialog = null;
    toast('Authenticator app turned off');
    await loadTotp();
  }

  // ---- ssh keys ----
  async function addKey(v: Record<string, string>) {
    await api.addSSHKey(v['name'] ?? '', v['key'] ?? '', v['password'] ?? '');
    dialog = null;
    toast('SSH key added');
    await loadKeys();
  }
  async function deleteKey(k: Credential) {
    await api.deleteSSHKey(k.id);
    dialog = null;
    toast(`Removed “${k.name}”`);
    await loadKeys();
  }

  // ---- app tokens ----
  async function newToken(v: Record<string, string>) {
    const t = await api.createAppToken(v['name'] ?? '', v['password'] ?? '');
    dialog = { kind: 'token', value: t.token ?? '' };
    await loadTokens();
  }
  async function revokeToken(t: Credential) {
    await api.deleteAppToken(t.id);
    dialog = null;
    toast(`Revoked “${t.name}”`);
    await loadTokens();
  }

  // ---- connect a drive ----
  const host = location.host;
  const command = $derived.by(() => {
    if (tab === 'sftp') return server?.sftp.on ? `sftp -P ${server.sftp.port} ${user}@${location.hostname}` : '';
    if (!server?.webdav.on) return '';
    if (tab === 'windows') return `net use P: https://${host}/dav/ /user:${user} *`;
    return `sudo mount -t davfs https://${host}/dav/ /mnt/potatodrive`;
  });
  const tabs = ['windows', 'linux', 'sftp'] as const;
  const tabLabel = { windows: 'Windows', linux: 'Linux', sftp: 'SFTP' };

  function tabKey(e: KeyboardEvent) {
    const i = tabs.indexOf(tab);
    const move: Record<string, (typeof tabs)[number] | undefined> = {
      ArrowRight: tabs[(i + 1) % tabs.length],
      ArrowLeft: tabs[(i + tabs.length - 1) % tabs.length],
      Home: tabs[0],
      End: tabs[tabs.length - 1],
    };
    const next = move[e.key];
    if (!next) return;
    e.preventDefault();
    tab = next;
    document.getElementById(`tab-${next}`)?.focus();
  }
</script>

<svelte:head><title>Security · PotatoDrive</title></svelte:head>

<div class="page">
  <div class="page-head">
    <div>
      <h1>Security</h1>
      <p class="sub">How you sign in, and how programs connect on your behalf</p>
    </div>
  </div>

  {#if loadError}
    <div class="alert neg" role="alert"><Icon name="alert" small /><span>{loadError}</span></div>
  {/if}

  <div class="stack narrow">
    <section class="card section" aria-labelledby="h-password">
      <header><h2 id="h-password">Password</h2></header>
      <div class="rows">
        <div class="srow">
          <div class="t"><b>Change your password</b><span>Changing it signs you out everywhere else</span></div>
          <div class="r"><button type="button" class="btn secondary" onclick={() => (dialog = { kind: 'password' })}>Change password</button></div>
        </div>
      </div>
    </section>

    <section class="card section" aria-labelledby="h-passkeys">
      <header>
        <h2 id="h-passkeys">Passkeys</h2>
        <p>Sign in with your fingerprint, face or device PIN. A passkey replaces the password and the code</p>
      </header>
      <div class="rows">
        {#each passkeys ?? [] as p (p.id)}
          <div class="srow">
            <div class="t"><b>{p.name}</b><span>{when(p)}</span></div>
            <div class="r">
              <span class="chip">{p.synced ? 'Synced' : 'This device only'}</span>
              <IconButton icon="trash" label="Remove {p.name}" tipLeft onclick={() => (dialog = { kind: 'deletePasskey', item: p })} />
            </div>
          </div>
        {/each}
        <div class="srow">
          <p class="sub">
            {#if !server?.passkeys}Passkeys need this server to be opened by a domain name, not an address
            {:else if !passkeysSupported()}This browser cannot create passkeys
            {:else}Adding one asks for your password{/if}
          </p>
          <div class="r">
            <button type="button" class="btn secondary" disabled={!canPasskey} onclick={() => (dialog = { kind: 'addPasskey' })}><Icon name="plus" />Add passkey</button>
          </div>
        </div>
      </div>
    </section>

    <section class="card section" aria-labelledby="h-totp">
      <header><h2 id="h-totp">Authenticator app</h2></header>
      <div class="rows">
        <div class="srow">
          {#if totp?.enabled}
            <div class="t"><b>On</b><span>{totp.recoveryCodesLeft} recovery {totp.recoveryCodesLeft === 1 ? 'code' : 'codes'} left</span></div>
            <div class="r"><button type="button" class="btn danger" onclick={() => (dialog = { kind: 'totpOff' })}>Turn off</button></div>
          {:else}
            <div class="t"><b>Off</b><span>Ask for a 6 digit code from your phone when signing in with a password</span></div>
            <div class="r"><button type="button" class="btn secondary" disabled={!totp} onclick={() => (showTotp = true)}>Turn on</button></div>
          {/if}
        </div>
      </div>
    </section>

    <section class="card section" aria-labelledby="h-ssh">
      <header>
        <h2 id="h-ssh">SSH keys</h2>
        <p>For SFTP. Only keys are accepted, never a password</p>
      </header>
      <div class="rows">
        {#each keys ?? [] as k (k.id)}
          <div class="srow">
            <div class="t">
              <b>{k.name}</b>
              <span class="fp">{k.fingerprint}</span>
            </div>
            <div class="r">
              <span class="muted">{k.lastUsedAt ? `used ${relativeTime(k.lastUsedAt)}` : 'never used'}</span>
              <IconButton icon="trash" label="Remove {k.name}" tipLeft onclick={() => (dialog = { kind: 'deleteKey', item: k })} />
            </div>
          </div>
        {/each}
        <div class="srow">
          <p class="sub">Paste a public key such as id_ed25519.pub</p>
          <div class="r"><button type="button" class="btn secondary" onclick={() => (dialog = { kind: 'addKey' })}><Icon name="plus" />Add key</button></div>
        </div>
      </div>
    </section>

    <section class="card section" aria-labelledby="h-drive">
      <header>
        <h2 id="h-drive">Connect a drive</h2>
        <p>Mount your shares as a folder on your computer. Use your user name, and an app token as the password</p>
      </header>
      <div class="tabs" role="tablist" aria-label="Where to connect from" tabindex="-1" onkeydown={tabKey}>
        {#each tabs as t (t)}
          <button type="button" id="tab-{t}" class="tab" role="tab" aria-selected={tab === t} aria-controls="pane-drive" tabindex={tab === t ? 0 : -1} onclick={() => (tab = t)}>{tabLabel[t]}</button>
        {/each}
      </div>
      <div id="pane-drive" role="tabpanel" aria-labelledby="tab-{tab}">
        {#if command}
          <div class="code">
            <code>{command}</code>
            <IconButton icon="copy" label="Copy the command" tipLeft onclick={() => copyText(command, 'Command')} />
          </div>
        {:else}
          <p class="note">{tab === 'sftp' ? 'SFTP' : 'WebDAV'} is not turned on for this server.</p>
        {/if}
        <p class="note">
          {#if tab === 'windows'}
            {server?.certificate.selfSigned ? 'With a self-signed certificate, your computer must trust it first. ' : ''}Windows needs the WebClient service running.
          {:else if tab === 'linux'}
            Needs the davfs2 package. {server?.certificate.selfSigned ? 'With a self-signed certificate, your computer must trust it first.' : ''}
          {:else}
            Uses a key from the list above. A password is never accepted.
          {/if}
        </p>
      </div>
      {#if tab !== 'sftp'}
        <div class="rows">
          {#each tokens ?? [] as t (t.id)}
            <div class="srow">
              <div class="t"><b>{t.name}</b><span>{when(t)}</span></div>
              <div class="r"><button type="button" class="btn danger" aria-label="Revoke {t.name}" onclick={() => (dialog = { kind: 'revokeToken', item: t })}>Revoke</button></div>
            </div>
          {/each}
          <div class="srow">
            <p class="sub">A token works for one program and can be revoked on its own</p>
            <div class="r"><button type="button" class="btn secondary" onclick={() => (dialog = { kind: 'newToken' })}><Icon name="plus" />Create token</button></div>
          </div>
        </div>
      {/if}
    </section>
  </div>
</div>

{#if dialog?.kind === 'password'}
  <FormDialog
    title="Change password"
    confirmLabel="Change password"
    fields={[
      { name: 'current', label: 'Current password', type: 'password', autocomplete: 'current-password' },
      { name: 'next', label: 'New password', type: 'password', autocomplete: 'new-password', hint: 'At least 12 characters' },
      { name: 'repeat', label: 'New password again', type: 'password', autocomplete: 'new-password' },
    ]}
    onsubmit={changePassword}
    oncancel={() => (dialog = null)}
  />
{:else if dialog?.kind === 'addPasskey'}
  <FormDialog
    title="Add a passkey"
    intro="Your browser will ask you to confirm with your fingerprint, face or device PIN."
    confirmLabel="Continue"
    fields={[
      { name: 'name', label: 'What to call it', hint: 'For example, “MacBook Touch ID”' },
      { name: 'password', label: 'Your password', type: 'password', autocomplete: 'current-password' },
    ]}
    onsubmit={addPasskey}
    oncancel={() => (dialog = null)}
  />
{:else if dialog?.kind === 'deletePasskey'}
  {@const p = dialog.item}
  <FormDialog
    title="Remove “{p.name}”?"
    intro="You will not be able to sign in with it any more."
    confirmLabel="Remove"
    danger
    fields={[{ name: 'password', label: 'Your password', type: 'password', autocomplete: 'current-password' }]}
    onsubmit={(v) => deletePasskey(p, v)}
    oncancel={() => (dialog = null)}
  />
{:else if dialog?.kind === 'totpOff'}
  <FormDialog
    title="Turn off the authenticator app?"
    intro="Signing in with a password will no longer ask for a code, and your recovery codes stop working."
    confirmLabel="Turn off"
    danger
    fields={[{ name: 'password', label: 'Your password', type: 'password', autocomplete: 'current-password' }]}
    onsubmit={totpOff}
    oncancel={() => (dialog = null)}
  />
{:else if dialog?.kind === 'addKey'}
  <FormDialog
    title="Add an SSH key"
    confirmLabel="Add key"
    fields={[
      { name: 'name', label: 'What to call it', hint: 'For example, “work laptop”' },
      { name: 'key', label: 'Public key', type: 'textarea', mono: true, hint: 'The contents of a file such as id_ed25519.pub' },
      { name: 'password', label: 'Your password', type: 'password', autocomplete: 'current-password' },
    ]}
    onsubmit={addKey}
    oncancel={() => (dialog = null)}
  />
{:else if dialog?.kind === 'newToken'}
  <FormDialog
    title="Create an app token"
    intro="Use it as the password in a program that cannot ask for a code or a passkey, such as Windows Explorer."
    confirmLabel="Create token"
    fields={[
      { name: 'name', label: 'What to call it', hint: 'For example, “Explorer drive”' },
      { name: 'password', label: 'Your password', type: 'password', autocomplete: 'current-password' },
    ]}
    onsubmit={newToken}
    oncancel={() => (dialog = null)}
  />
{:else if dialog?.kind === 'token'}
  {@const value = dialog.value}
  <ConfirmDialog title="Your app token" confirmLabel="I have copied it" dismissible={false} onconfirm={closeDialog} oncancel={closeDialog}>
    <p>Copy it now. For safety it is not shown again.</p>
    <div class="copybox">
      <code aria-label="App token">{value}</code>
      <button type="button" class="btn secondary" onclick={() => copyText(value, 'Token')}><Icon name="copy" />Copy</button>
    </div>
  </ConfirmDialog>
{:else if dialog?.kind === 'deleteKey'}
  {@const k = dialog.item}
  <ConfirmDialog title="Remove “{k.name}”?" confirmLabel="Remove" danger onconfirm={() => deleteKey(k)} oncancel={() => (dialog = null)}>
    <p>It can no longer be used to sign in over SFTP.</p>
  </ConfirmDialog>
{:else if dialog?.kind === 'revokeToken'}
  {@const t = dialog.item}
  <ConfirmDialog title="Revoke “{t.name}”?" confirmLabel="Revoke" danger onconfirm={() => revokeToken(t)} oncancel={() => (dialog = null)}>
    <p>Whatever uses this token loses its access to your files.</p>
  </ConfirmDialog>
{/if}

{#if showTotp}
  <TotpSheet
    onclose={() => {
      showTotp = false;
      void loadTotp();
    }}
  />
{/if}
