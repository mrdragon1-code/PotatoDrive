<script lang="ts">
  import Icon from '../components/Icon.svelte';
  import { api, ApiError, type Entry, type PublicInfo } from '../lib/api';
  import { baseName, formatBytes, formatModified, joinPath } from '../lib/format';
  import { errorOf, xhrSend } from '../lib/xhr';
  import { messageOf } from '../lib/toast.svelte';

  let { token }: { token: string } = $props();

  let info = $state<PublicInfo | null>(null);
  let gone = $state(false);
  let error = $state('');
  let password = $state('');
  let busy = $state(false);
  let entries = $state<Entry[]>([]);
  let dir = $state('');
  let sent = $state<{ name: string; state: 'sending' | 'done' | 'failed'; text: string }[]>([]);
  let input: HTMLInputElement | undefined = $state();

  async function load() {
    try {
      info = await api.pub.info(token);
      if (info.unlocked && info.kind === 'download' && info.dir) await list();
    } catch (e) {
      if (e instanceof ApiError && e.code === 'link_not_found') gone = true;
      else error = messageOf(e);
    }
  }
  $effect(() => {
    void load();
  });

  // The newest request wins: with quick clicks an older answer must not
  // replace the folder the person just asked for, and the folder shown only
  // changes once its contents arrive.
  let latest = 0;
  async function list(target = dir): Promise<void> {
    const mine = ++latest;
    try {
      const found = (await api.pub.list(token, target)).sort(
        (a, b) => Number(b.dir) - Number(a.dir) || a.name.localeCompare(b.name, undefined, { numeric: true }),
      );
      if (mine !== latest) return;
      entries = found;
      dir = target;
      error = '';
    } catch (e) {
      if (mine === latest) error = messageOf(e);
    }
  }

  async function unlock(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = '';
    try {
      await api.pub.unlock(token, password);
      password = '';
      await load();
    } catch (err) {
      error = messageOf(err);
    } finally {
      busy = false;
    }
  }

  const open = (name: string) => list(joinPath(dir, name));
  const up = () => list(dir.includes('/') ? dir.slice(0, dir.lastIndexOf('/')) : '');

  async function upload(files: File[]) {
    for (const file of files) {
      sent.push({ name: file.name, state: 'sending', text: '' });
      const entry = sent[sent.length - 1];
      if (!entry) continue;
      try {
        const res = await xhrSend({
          method: 'PUT',
          url: api.pub.uploadUrl(token, file.name),
          headers: { 'Content-Type': 'application/octet-stream' },
          body: file,
          onProgress: (n) => (entry.text = `${formatBytes(n)} of ${formatBytes(file.size)}`),
        });
        if (res.status !== 201) throw errorOf(res);
        entry.state = 'done';
        entry.text = formatBytes(file.size);
      } catch (e) {
        entry.state = 'failed';
        entry.text = messageOf(e);
      }
    }
  }

  function picked() {
    if (!input?.files) return;
    void upload([...input.files]);
    input.value = '';
  }

  const crumbs = $derived(dir === '' ? [] : dir.split('/'));
</script>

<svelte:head><title>{info?.name ?? 'Shared with you'} · PotatoDrive</title></svelte:head>

<main class="public" id="main" tabindex="-1">
  <div class="box">
    <div class="brand">
      <svg class="mark" viewBox="0 0 20 20" aria-hidden="true"><ellipse cx="10" cy="10" rx="8.5" ry="6.5" transform="rotate(-18 10 10)" /></svg>
      PotatoDrive
    </div>

    {#if gone}
      <div class="card empty">
        <h1 class="sr">Link not available</h1>
        <h2>This link does not work</h2>
        <p>It may have expired or been turned off. Ask the person who sent it for a new one.</p>
      </div>
    {:else if error && !info}
      <div class="alert neg" role="alert"><Icon name="alert" small /><span>{error}</span></div>
    {:else if info && !info.unlocked}
      <form class="card pad stack" onsubmit={unlock}>
        <h1>This link needs a password</h1>
        <p class="sub">The person who shared it gave you the password separately.</p>
        <div class="field">
          <label for="pub-password">Password</label>
          <input id="pub-password" class="input" type="password" autocomplete="off" bind:value={password} required data-autofocus />
        </div>
        {#if error}<div class="alert neg" role="alert"><Icon name="alert" small /><span>{error}</span></div>{/if}
        <button class="btn primary lg" type="submit" disabled={busy}>Open</button>
      </form>
    {:else if info}
      {#if info.kind === 'upload'}
        <div class="card pad stack">
          <h1>Send files</h1>
          <p class="sub">Files you choose are added to the folder that was shared with you. You will not see what is already in it.</p>
          <button class="btn primary lg" type="button" onclick={() => input?.click()}><Icon name="upload" />Choose files</button>
          <input class="sr" type="file" multiple bind:this={input} onchange={picked} tabindex="-1" aria-label="Choose files to send" />
          {#if sent.length > 0}
            <ul class="links" aria-label="Files sent">
              {#each sent as s, i (i)}
                <li class="linkrow">
                  <div class="t"><b>{s.name}</b><span class:bad={s.state === 'failed'} role={s.state === 'failed' ? 'alert' : undefined}>{s.state === 'done' ? 'Sent · ' : ''}{s.text}</span></div>
                  {#if s.state === 'done'}<Icon name="check" />{/if}
                </li>
              {/each}
            </ul>
          {/if}
        </div>
      {:else if info.dir}
        <div class="card pad">
          {#if dir !== ''}
            <nav class="crumbs" aria-label="Location">
              <button type="button" class="link" onclick={() => list('')}>{info.name}</button>
              {#each crumbs as c, i (i)}<Icon name="chevron-right" /><span>{c}</span>{/each}
            </nav>
          {/if}
          <h1>{dir === '' ? info.name : baseName(dir)}</h1>
        </div>
        <div class="card table">
          {#if dir !== ''}
            <div class="tr pub"><span class="name"><button type="button" onclick={up}><Icon name="chevron-right" /><span>Back</span></button></span></div>
          {/if}
          {#each entries as e (e.name)}
            <div class="tr pub">
              <span class="name">
                {#if e.dir}
                  <button type="button" onclick={() => open(e.name)}><Icon name="folder" /><span>{e.name}</span></button>
                {:else}
                  <a href={api.pub.downloadUrl(token, joinPath(dir, e.name))} download><Icon name="file" /><span>{e.name}</span></a>
                {/if}
              </span>
              <span class="when">{formatModified(e.modified)}</span>
              <span class="sz">{e.dir ? '–' : formatBytes(e.size)}</span>
            </div>
          {:else}
            <div class="empty"><h2>This folder is empty</h2></div>
          {/each}
        </div>
        {#if error}<div class="alert neg" role="alert"><Icon name="alert" small /><span>{error}</span></div>{/if}
      {:else}
        <div class="card pad stack">
          <h1>{info.name}</h1>
          <p class="sub">Shared with you.</p>
          <a class="btn primary lg" href={api.pub.downloadUrl(token, '')} download><Icon name="download" />Download</a>
        </div>
      {/if}
      {#if info.expiresAt}<p class="muted">This link works until {new Date(info.expiresAt).toLocaleString()}.</p>{/if}
    {/if}
  </div>
</main>
