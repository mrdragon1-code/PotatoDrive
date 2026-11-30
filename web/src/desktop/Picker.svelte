<script lang="ts">
  import { onMount, tick } from 'svelte';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import Icon from '../components/Icon.svelte';
  import IconButton from '../components/IconButton.svelte';
  import { colons, desktop, hostOf, problem, type LocalStatus, type Probe, type Server } from './desktop';

  let servers = $state<Server[]>([]);
  let loading = $state(true);
  let listError = $state('');
  let connecting = $state('');
  let connectError = $state('');
  let removing = $state<Server | undefined>();
  let status = $state('');

  let address = $state('');
  let name = $state('');
  let checking = $state(false);
  let adding = $state(false);
  let found = $state<Probe | undefined>();
  let addError = $state('');
  let canPin = $state(false);

  let local = $state<LocalStatus | undefined>();
  let adminName = $state('');
  let adminPassword = $state('');
  let localBusy = $state(false);
  let localError = $state('');
  let poll: ReturnType<typeof setTimeout> | undefined;
  let foundTitle: HTMLHeadingElement | undefined = $state();
  let main: HTMLElement | undefined = $state();

  async function load() {
    try {
      servers = await desktop.list();
      listError = '';
    } catch (e) {
      listError = problem(e);
    } finally {
      loading = false;
    }
  }

  async function loadLocal() {
    try {
      local = await desktop.localStatus();
    } catch {
      local = undefined;
    }
    // A server that started by itself when the app opened is not ready yet:
    // look again until it is.
    clearTimeout(poll);
    if (local?.starting) poll = setTimeout(() => void loadLocal(), 1000);
  }

  onMount(() => {
    void load();
    void loadLocal();
    return () => clearTimeout(poll);
  });

  async function connect(s: Server) {
    connecting = s.id;
    connectError = '';
    try {
      await desktop.connect(s.id);
    } catch (e) {
      connectError = problem(e);
      connecting = '';
    }
  }

  async function check(e: SubmitEvent) {
    e.preventDefault();
    checking = true;
    addError = '';
    found = undefined;
    status = '';
    try {
      found = await desktop.probe(address);
      name = found.name;
      // Asked now, not when the page opened: the window may not have taken
      // the check on certificates yet at that point.
      canPin = await desktop.pinningSupported();
      // The step that decides whether to trust a certificate starts at its title.
      await tick();
      foundTitle?.focus();
    } catch (err) {
      addError = problem(err);
    } finally {
      checking = false;
    }
  }

  async function add() {
    if (!found) return;
    adding = true;
    addError = '';
    try {
      const added = await desktop.add(address, name, found.trusted ? null : found.fingerprint);
      status = `Added ${added.name}`;
      address = '';
      name = '';
      found = undefined;
      await load();
    } catch (err) {
      addError = problem(err);
    } finally {
      adding = false;
    }
  }

  async function remove() {
    if (!removing) return;
    try {
      await desktop.remove(removing.id);
    } catch (e) {
      // The dialog shows what a thrown error says.
      throw new Error(problem(e));
    }
    status = `Removed ${removing.name}`;
    removing = undefined;
    await load();
    // The row that had focus is gone: start again from the page.
    await tick();
    main?.focus({ preventScroll: true });
  }

  async function startLocal(e: SubmitEvent) {
    e.preventDefault();
    localBusy = true;
    localError = '';
    try {
      const first = local?.initialized === false;
      await desktop.startLocal(first ? adminName.trim() : null, first ? adminPassword : null);
      adminPassword = '';
      status = 'The server on this computer is running';
      await Promise.all([load(), loadLocal()]);
    } catch (err) {
      localError = problem(err);
    } finally {
      localBusy = false;
    }
  }

  async function stopLocal() {
    localBusy = true;
    localError = '';
    try {
      await desktop.stopLocal();
      status = 'The server on this computer is stopped';
      await loadLocal();
    } catch (err) {
      localError = problem(err);
    } finally {
      localBusy = false;
    }
  }

  function edited() {
    found = undefined;
    addError = '';
  }
</script>

<div class="login">
  <div class="form-side">
    <div class="brand">
      <svg class="mark" viewBox="0 0 20 20" aria-hidden="true"><ellipse cx="10" cy="10" rx="8.5" ry="6.5" transform="rotate(-18 10 10)" /></svg>
      PotatoDrive
    </div>
    <div class="center">
      <main class="box" id="main" tabindex="-1" bind:this={main}>
        <h1>Servers</h1>
        <p class="lede">Choose where to connect</p>

        {#if listError}
          <div class="alert neg" role="alert"><Icon name="alert" small /><span>{listError}</span></div>
        {:else if !loading && servers.length === 0}
          <p class="help">No server yet. Add the first one on the right</p>
        {/if}

        {#if servers.length > 0}
          <ul class="servers">
            {#each servers as s (s.id)}
              <li class="srv">
                <div class="who">
                  <span class="nm">{s.name}</span>
                  <span class="addr">{hostOf(s.origin)}</span>
                  {#if s.pin}<span class="chip"><Icon name="lock" small />Own certificate</span>{/if}
                </div>
                <button type="button" class="btn primary" onclick={() => connect(s)} disabled={connecting !== ''}>
                  {connecting === s.id ? 'Connecting' : 'Connect'}
                </button>
                <IconButton icon="trash" label="Remove {s.name}" tipLeft onclick={() => (removing = s)} disabled={connecting !== ''} />
              </li>
            {/each}
          </ul>
        {/if}
        {#if connectError}
          <div class="alert neg" role="alert"><Icon name="alert" small /><span>{connectError}</span></div>
        {/if}
        <p class="sr" role="status">{status}</p>
      </main>
    </div>
  </div>

  <div class="server">
    <div class="server-card">
      <span class="label">Add a server</span>
      <form onsubmit={check}>
        <div class="field">
          <label for="address">Address</label>
          <input
            id="address"
            class="input"
            bind:value={address}
            oninput={edited}
            autocapitalize="none"
            autocomplete="off"
            spellcheck="false"
            aria-describedby="address-hint"
            required
          />
          <span class="hint" id="address-hint">A host name or IP address, with the port if it is not 443, such as nas.local:8443</span>
        </div>
        <button type="submit" class="btn secondary" disabled={checking || adding}>{checking ? 'Checking' : 'Check the server'}</button>
      </form>

      {#if addError}
        <div class="alert neg" role="alert"><Icon name="alert" small /><span>{addError}</span></div>
      {/if}

      {#if found}
        <div class="found">
          <h2 class="found-title" tabindex="-1" bind:this={foundTitle}>{found.trusted ? 'Ready to add' : 'Check this certificate'}</h2>
          <div class="field">
            <label for="name">Name</label>
            <input id="name" class="input" bind:value={name} maxlength="60" autocomplete="off" />
          </div>
          <dl class="dl">
            <div class="r"><dt>Address</dt><dd>{hostOf(found.origin)}</dd></div>
            <div class="r stack">
              <dt>Certificate</dt>
              <dd>
                {#each colons(found.fingerprint) as half (half)}<span>{half}</span>{/each}
                <small>{found.trusted ? 'This computer trusts it' : 'This computer does not know it'}</small>
              </dd>
            </div>
          </dl>
          {#if found.trusted}
            <button type="button" class="btn primary" onclick={add} disabled={adding}>Add server</button>
          {:else if canPin}
            <div class="alert" role="note">
              <Icon name="shield" small />
              <span>
                The server made this certificate itself. Compare the fingerprint with the one the server printed when it started, or shows
                on its sign-in page. Trust it only if they are the same
              </span>
            </div>
            <button type="button" class="btn primary" onclick={add} disabled={adding}>Trust this certificate and add</button>
          {:else}
            <div class="alert" role="note">
              <Icon name="alert" small />
              <span>
                This system does not accept a server's own certificate yet. Install the certificate in the system's store, or give the
                server one from a public authority
              </span>
            </div>
          {/if}
        </div>
      {/if}

      {#if local?.available}
        <section class="local" aria-labelledby="local-title">
          <span class="label" id="local-title">This computer</span>
          <p class="sub">Run a PotatoDrive server here, for yourself. Only this computer can reach it</p>
          {#if local.running}
            <p class="state"><span class="dot"></span>Running at <span class="mono">{local.address}</span></p>
            <button type="button" class="btn secondary" onclick={stopLocal} disabled={localBusy}>Stop the server</button>
          {:else}
            <form onsubmit={startLocal}>
              {#if !local.initialized}
                <div class="field">
                  <label for="admin-name">Administrator name</label>
                  <input id="admin-name" class="input" bind:value={adminName} autocapitalize="none" autocomplete="off" spellcheck="false" required />
                </div>
                <div class="field">
                  <label for="admin-password">Administrator password</label>
                  <input id="admin-password" class="input" type="password" bind:value={adminPassword} autocomplete="new-password" required />
                </div>
              {/if}
              <button type="submit" class="btn secondary" disabled={localBusy || local.starting}>
                {localBusy || local.starting ? 'Starting' : 'Start the server'}
              </button>
            </form>
          {/if}
          {#if localError}
            <div class="alert neg" role="alert"><Icon name="alert" small /><span>{localError}</span></div>
          {/if}
        </section>
      {/if}
    </div>
  </div>
</div>

{#if removing}
  <ConfirmDialog title="Remove {removing.name}?" confirmLabel="Remove server" danger onconfirm={remove} oncancel={() => (removing = undefined)}>
    <p>The server is not touched. You can add it again later</p>
  </ConfirmDialog>
{/if}

<style>
  .servers {
    list-style: none;
    margin: 0;
    padding: 0;
    display: grid;
    border: 1px solid var(--line);
    border-radius: 16px;
    background: var(--card);
    overflow: hidden;
  }
  .srv {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto auto;
    align-items: center;
    gap: 8px;
    padding: 12px 12px 12px 20px;
    border-top: 1px solid var(--line);
  }
  .srv:first-child {
    border-top: 0;
  }
  .who {
    display: grid;
    gap: 2px;
    min-width: 0;
  }
  .nm {
    font-weight: 500;
    overflow-wrap: anywhere;
  }
  .addr {
    font-family: var(--mono);
    font-size: 13px;
    color: var(--text-3);
    overflow-wrap: anywhere;
  }
  .who .chip {
    justify-self: start;
    margin-top: 4px;
  }
  .local {
    display: grid;
    gap: 12px;
    margin-top: 32px;
    padding-top: 24px;
    border-top: 1px solid var(--line);
  }
  .local .state {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .local form {
    gap: 16px;
  }
  .local .field {
    width: 100%;
  }
  .found-title {
    font-size: 16px;
    line-height: 24px;
    font-weight: 500;
  }
  .found-title:focus {
    outline: none;
  }
  .found {
    display: grid;
    gap: 16px;
    margin-top: 20px;
  }
  .server-card form {
    display: grid;
    gap: 12px;
    justify-items: start;
  }
  .server-card .alert {
    margin-top: 16px;
  }
</style>
