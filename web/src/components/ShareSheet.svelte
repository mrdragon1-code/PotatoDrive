<script lang="ts">
  import { tick } from 'svelte';
  import Sheet from './Sheet.svelte';
  import Icon from './Icon.svelte';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import { api, type ShareLink } from '../lib/api';
  import { formatDate, timeUntil } from '../lib/format';
  import { messageOf, toast } from '../lib/toast.svelte';
  import { copyText } from '../lib/clipboard';

  let { share, path, dir, onclose }: { share: string; path: string; dir: boolean; onclose: () => void } = $props();

  const id = $props.id();
  const shown = $derived(path === '.' || path === '' ? share : `${share} / ${path.split('/').join(' / ')}`);

  let links = $state<ShareLink[]>([]);
  let loadError = $state('');
  let kind = $state<'download' | 'upload'>('download');
  let usePassword = $state(true);
  let password = $state('');
  let hours = $state('168');
  let limit = $state('');
  let uploadMiB = $state('');
  let uploadFiles = $state('');
  let busy = $state(false);
  let error = $state('');
  let created = $state<ShareLink | null>(null);
  let revoking = $state<ShareLink | null>(null);

  const normal = $derived(path === '' ? '.' : path);
  const mine = $derived(links.filter((l) => l.path === normal));
  const url = $derived(created?.token ? `${location.origin}/s/${created.token}` : '');

  async function load() {
    try {
      links = await api.links(share);
      loadError = '';
    } catch (e) {
      loadError = messageOf(e);
    }
  }
  $effect(() => {
    void load();
  });

  const count = (s: string): number => (s.trim() === '' ? 0 : Number(s));

  async function create(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = '';
    try {
      created = await api.createLink(share, {
        path: normal,
        kind,
        password: usePassword ? password : undefined,
        expiresInHours: Number(hours),
        maxDownloads: kind === 'download' ? count(limit) : undefined,
        maxUploadMiB: kind === 'upload' ? count(uploadMiB) : undefined,
        maxUploadFiles: kind === 'upload' ? count(uploadFiles) : undefined,
      });
      password = '';
      // The button that was pressed is gone with the form: start at the one that ends this step.
      await tick();
      document.getElementById(`${id}-done`)?.focus();
      await load();
    } catch (err) {
      error = messageOf(err);
    } finally {
      busy = false;
    }
  }

  async function revoke(l: ShareLink) {
    await api.revokeLink(share, l.id);
    revoking = null;
    toast('Link turned off');
    await load();
  }

  // The two kinds are a radio group: one tab stop, and the arrow keys move the choice.
  function kindKey(e: KeyboardEvent) {
    if (!dir || !['ArrowRight', 'ArrowLeft', 'ArrowDown', 'ArrowUp'].includes(e.key)) return;
    e.preventDefault();
    kind = kind === 'download' ? 'upload' : 'download';
    document.getElementById(`${id}-kind-${kind}`)?.focus();
  }

  function describe(l: ShareLink): string {
    const parts: string[] = [];
    if (l.revoked) parts.push('Turned off');
    else if (l.expiresAt && Date.parse(l.expiresAt) <= Date.now()) parts.push('Expired');
    else parts.push(l.expiresAt ? `Expires in ${timeUntil(l.expiresAt)}` : 'No expiry');
    if (l.kind === 'download') parts.push(l.maxDownloads ? `${l.downloads} of ${l.maxDownloads} downloads` : `${l.downloads} downloads`);
    else parts.push(`${l.uploadedFiles} of ${l.maxUploadFiles} files`);
    return parts.join(' · ');
  }
</script>

<!-- The address is shown once, so only the Done button closes the sheet after it is made. -->
<Sheet title={created ? 'Link ready' : 'Share link'} subtitle={shown} dismissible={!created} {onclose}>
  {#if created}
    <div class="stack">
      <p class="sub">Copy the link now. For safety it is not shown again.</p>
      <div class="copybox">
        <code aria-label="The link">{url}</code>
        <button type="button" class="btn secondary" onclick={() => copyText(url, 'Link')}><Icon name="copy" />Copy link</button>
      </div>
      <p class="muted">
        {created.kind === 'upload' ? 'Anyone with it can add files to this folder' : 'Anyone with it can download'}{created.hasPassword ? ', after entering the password' : ''}.
      </p>
    </div>
  {:else}
    <form id="{id}-form" class="stack" onsubmit={create}>
      <div class="field">
        <span class="label" id="{id}-type">Type</span>
        <div class="seg" role="radiogroup" aria-labelledby="{id}-type" tabindex="-1" onkeydown={kindKey}>
          <button type="button" id="{id}-kind-download" role="radio" aria-checked={kind === 'download'} tabindex={kind === 'download' ? 0 : -1} onclick={() => (kind = 'download')}>Download</button>
          <button type="button" id="{id}-kind-upload" role="radio" aria-checked={kind === 'upload'} tabindex={kind === 'upload' ? 0 : -1} disabled={!dir} onclick={() => (kind = 'upload')}>Upload</button>
        </div>
        {#if !dir}<span class="hint">Upload links point to a folder</span>{/if}
      </div>

      <div class="inline">
        <div class="t">
          <b id="{id}-pw">Password</b>
          <span>People need it to open the link</span>
        </div>
        <button type="button" class="switch" role="switch" aria-checked={usePassword} aria-labelledby="{id}-pw" onclick={() => (usePassword = !usePassword)}></button>
      </div>
      {#if usePassword}
        <div class="field">
          <label for="{id}-password">Link password</label>
          <input id="{id}-password" class="input" type="password" autocomplete="new-password" bind:value={password} aria-describedby="{id}-pwhint" required />
          <span class="hint" id="{id}-pwhint">At least 12 characters</span>
        </div>
      {/if}

      <div class="field">
        <label for="{id}-expires">Expires</label>
        <div class="select">
          <select id="{id}-expires" class="input" bind:value={hours}>
            <option value="1">In 1 hour</option>
            <option value="24">In 1 day</option>
            <option value="168">In 7 days</option>
            <option value="720">In 30 days</option>
            <option value="0">Never</option>
          </select>
          <Icon name="chevron-down" small />
        </div>
      </div>

      {#if kind === 'download'}
        <div class="field">
          <label for="{id}-limit">Download limit</label>
          <input id="{id}-limit" class="input" inputmode="numeric" pattern="[0-9]*" bind:value={limit} aria-describedby="{id}-limit-hint" />
          <span class="hint" id="{id}-limit-hint">Leave empty for no limit</span>
        </div>
      {:else}
        <div class="pair">
          <div class="field">
            <label for="{id}-mib">Size limit (MiB)</label>
            <input id="{id}-mib" class="input" inputmode="numeric" pattern="[0-9]*" bind:value={uploadMiB} aria-describedby="{id}-quota-hint" />
          </div>
          <div class="field">
            <label for="{id}-files">File limit</label>
            <input id="{id}-files" class="input" inputmode="numeric" pattern="[0-9]*" bind:value={uploadFiles} aria-describedby="{id}-quota-hint" />
          </div>
        </div>
        <span class="hint" id="{id}-quota-hint">Leave empty for the server's default quota</span>
      {/if}

      {#if error}
        <div class="alert neg" role="alert"><Icon name="alert" small /><span>{error}</span></div>
      {/if}
    </form>

    <div class="field">
      <span class="label" id="{id}-existing">Existing links</span>
      {#if loadError}
        <div class="alert neg" role="alert"><Icon name="alert" small /><span>{loadError}</span></div>
      {:else if mine.length === 0}
        <p class="muted">No links to this {dir ? 'folder' : 'file'} yet.</p>
      {:else}
        <ul class="links" aria-labelledby="{id}-existing">
          {#each mine as l (l.id)}
            <li class="linkrow">
              <div class="t">
                <b>{l.kind === 'download' ? 'Download' : 'Upload'}{l.hasPassword ? ' · password' : ''}</b>
                <span>{describe(l)}</span>
              </div>
              {#if !l.revoked}
                <button type="button" class="btn danger" aria-label="Revoke the {l.kind} link made on {formatDate(l.createdAt)}" onclick={() => (revoking = l)}>Revoke</button>
              {/if}
            </li>
          {/each}
        </ul>
      {/if}
    </div>
  {/if}

  {#snippet footer()}
    {#if created}
      <button type="button" id="{id}-done" class="btn primary" onclick={onclose}>Done</button>
    {:else}
      <button type="button" class="btn secondary" onclick={onclose}>Cancel</button>
      <button type="submit" class="btn primary" form="{id}-form" disabled={busy}>Create link</button>
    {/if}
  {/snippet}
</Sheet>

{#if revoking}
  {@const l = revoking}
  <ConfirmDialog title="Turn off this link?" confirmLabel="Turn off" danger onconfirm={() => revoke(l)} oncancel={() => (revoking = null)}>
    <p>People who have the link can no longer use it. This cannot be undone.</p>
  </ConfirmDialog>
{/if}
