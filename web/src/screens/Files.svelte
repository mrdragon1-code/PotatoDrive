<script lang="ts">
  import { tick } from 'svelte';
  import Icon from '../components/Icon.svelte';
  import IconButton from '../components/IconButton.svelte';
  import ConfirmDialog from '../components/ConfirmDialog.svelte';
  import InputDialog from '../components/InputDialog.svelte';
  import ShareSheet from '../components/ShareSheet.svelte';
  import { api, type Entry, type Level } from '../lib/api';
  import { navigate, filesHref } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';
  import { enqueue, onUploaded } from '../lib/uploads.svelte';
  import { baseName, formatBytes, formatCount, formatModified, joinPath } from '../lib/format';
  import { shareHue } from '../lib/colors';
  import { Loading } from '../lib/loading.svelte';
  import { messageOf, toast, toastError } from '../lib/toast.svelte';

  let { share, path }: { share: string | null; path: string } = $props();

  let entries = $state<Entry[]>([]);
  let level = $state<Level>('read');
  let error = $state('');
  let loaded = $state(false);
  let selected = $state<string[]>([]);
  let filter = $state('');
  let sortKey = $state<'name' | 'modified' | 'size'>('name');
  let sortDir = $state<1 | -1>(1);
  let focusIndex = $state(0);
  let over = $state(false);
  let dragDepth = 0;
  let fileInput: HTMLInputElement | undefined = $state();
  let filterInput: HTMLInputElement | undefined = $state();
  let grid: HTMLElement | undefined = $state();
  const loading = new Loading();

  // What a dialog is open for, if any.
  let creating = $state(false);
  let renaming = $state<Entry | null>(null);
  let moving = $state<Entry[] | null>(null);
  let deleting = $state<Entry[] | null>(null);
  let linkTarget = $state<{ path: string; dir: boolean } | null>(null);
  let replacing = $state<{ fresh: File[]; clash: File[] } | null>(null);

  const canWrite = $derived(level === 'write' || level === 'admin');
  const canShare = $derived(level === 'admin');
  const info = $derived(session.shares.find((s) => s.name === share));
  const crumbs = $derived(path === '' ? [] : path.split('/'));
  const title = $derived(path === '' ? (share ?? 'Files') : baseName(path));

  // Open the first share when none is named.
  $effect(() => {
    if (share === null && session.shares[0]) navigate(filesHref(session.shares[0].name), true);
  });

  // Only the newest request may change what is shown: a slow answer for the
  // folder left behind must not overwrite the one now open.
  let current: AbortController | undefined;

  async function load() {
    if (share === null) return;
    current?.abort();
    const ctl = new AbortController();
    current = ctl;
    loading.start();
    try {
      const l = await api.list(share, path, ctl.signal);
      if (ctl.signal.aborted) return;
      entries = l.entries;
      level = l.level;
      error = '';
      loaded = true;
    } catch (e) {
      if (ctl.signal.aborted) return;
      error = messageOf(e);
      loaded = true;
      entries = [];
    } finally {
      if (current === ctl) loading.stop();
    }
  }

  $effect(() => {
    void share;
    void path;
    selected = [];
    filter = '';
    focusIndex = 0;
    loaded = false;
    void load();
    return () => current?.abort();
  });

  // A finished upload into this folder refreshes the listing.
  $effect(() => onUploaded((s, dir) => {
    if (s === share && dir === path) void load();
  }));

  const rows = $derived.by(() => {
    const q = filter.trim().toLowerCase();
    const list = entries.filter((e) => q === '' || e.name.toLowerCase().includes(q));
    return list.sort((a, b) => {
      if (a.dir !== b.dir) return a.dir ? -1 : 1;
      let c = 0;
      if (sortKey === 'modified') c = Date.parse(a.modified) - Date.parse(b.modified);
      else if (sortKey === 'size') c = a.size - b.size;
      else c = a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' });
      return c * sortDir || a.name.localeCompare(b.name, undefined, { numeric: true });
    });
  });
  const chosen = $derived(rows.filter((e) => selected.includes(e.name)));
  const allChosen = $derived(rows.length > 0 && chosen.length === rows.length);
  const total = $derived(rows.reduce((n, e) => n + (e.dir ? 0 : e.size), 0));
  // After a delete or a filter the remembered row may be gone; the last row
  // keeps the tab stop so the list stays reachable by keyboard.
  const focusAt = $derived(Math.min(focusIndex, Math.max(rows.length - 1, 0)));

  function sortBy(key: typeof sortKey) {
    if (sortKey === key) sortDir = sortDir === 1 ? -1 : 1;
    else {
      sortKey = key;
      sortDir = 1;
    }
  }
  const ariaSort = (key: typeof sortKey) => (sortKey === key ? (sortDir === 1 ? 'ascending' : 'descending') : 'none');

  function toggle(name: string) {
    selected = selected.includes(name) ? selected.filter((n) => n !== name) : [...selected, name];
  }
  function toggleAll() {
    selected = allChosen ? [] : rows.map((e) => e.name);
  }

  const here = (name: string) => joinPath(path, name);

  function download(name: string) {
    if (share === null) return;
    const a = document.createElement('a');
    a.href = api.downloadUrl(share, here(name));
    a.download = '';
    document.body.append(a);
    a.click();
    a.remove();
  }

  function open(e: Entry) {
    if (share === null) return;
    if (e.dir) navigate(filesHref(share, here(e.name)));
    else download(e.name);
  }

  function focusRow(i: number) {
    const n = Math.max(0, Math.min(rows.length - 1, i));
    focusIndex = n;
    grid?.querySelector<HTMLElement>(`[data-row="${n}"]`)?.focus();
  }

  function rowKey(ev: KeyboardEvent, e: Entry, i: number) {
    // Keys pressed in a control inside the row keep their normal meaning.
    if (ev.target !== ev.currentTarget || ev.ctrlKey || ev.metaKey || ev.altKey) return;
    const target = chosen.length > 0 ? chosen : [e];
    switch (ev.key) {
      case 'ArrowDown': focusRow(i + 1); break;
      case 'ArrowUp': focusRow(i - 1); break;
      case 'Home': focusRow(0); break;
      case 'End': focusRow(rows.length - 1); break;
      case ' ': toggle(e.name); break;
      case 'Enter': open(e); break;
      case 'Delete': if (canWrite) deleting = target; else return; break;
      case 'F2': if (canWrite) renaming = e; else return; break;
      case 'Escape': selected = []; break;
      default: return;
    }
    ev.preventDefault();
  }

  function pageKey(ev: KeyboardEvent) {
    const t = ev.target as HTMLElement;
    if (t.matches('input, textarea, select') || t.isContentEditable || ev.ctrlKey || ev.metaKey || ev.altKey) return;
    // Not while a dialog or sheet is open: the filter is behind it.
    if (document.querySelector('[aria-modal="true"]')) return;
    if (ev.key === '/') {
      ev.preventDefault();
      filterInput?.focus();
    }
  }

  // ---- changes ----

  // After a refresh, the row that had keyboard focus may have gone with what
  // was deleted or moved; then focus starts again at the page, not nowhere.
  async function refocus() {
    await tick();
    if (document.activeElement === document.body) document.getElementById('main')?.focus({ preventScroll: true });
  }

  async function makeFolder(name: string) {
    if (share === null) return;
    await api.mkdir(share, here(name.trim()));
    creating = false;
    toast(`Created “${name.trim()}”`);
    await load();
  }

  async function rename(e: Entry, to: string) {
    if (share === null) return;
    await api.move(share, here(e.name), here(to.trim()));
    renaming = null;
    selected = [];
    await load();
    await refocus();
  }

  async function moveAll(list: Entry[], dest: string) {
    if (share === null) return;
    const to = dest.trim().replace(/^\/+|\/+$/g, '');
    try {
      for (const e of list) await api.move(share, here(e.name), joinPath(to, e.name));
    } catch (err) {
      await load();
      throw err;
    }
    moving = null;
    selected = [];
    toast(list.length === 1 ? `Moved “${list[0]?.name}”` : `Moved ${list.length} items`);
    await load();
    await refocus();
  }

  async function removeAll(list: Entry[]) {
    if (share === null) return;
    try {
      for (const e of list) await api.remove(share, here(e.name), true);
    } catch (err) {
      await load();
      throw err;
    }
    deleting = null;
    selected = [];
    toast(list.length === 1 ? `Deleted “${list[0]?.name}”` : `Deleted ${list.length} items`);
    await load();
    await refocus();
  }

  // ---- uploads ----

  function startUploads(files: File[]) {
    if (!canWrite || share === null || files.length === 0) return;
    const dirs = new Set(entries.filter((e) => e.dir).map((e) => e.name));
    const names = new Set(entries.map((e) => e.name));
    const usable = files.filter((f) => {
      if (!dirs.has(f.name)) return true;
      toastError(`“${f.name}” is the name of a folder here, so the file was skipped`);
      return false;
    });
    const clash = usable.filter((f) => names.has(f.name));
    const fresh = usable.filter((f) => !names.has(f.name));
    if (clash.length > 0) replacing = { fresh, clash };
    else enqueue(share, path, fresh, false);
  }

  async function confirmReplace() {
    if (!replacing || share === null) return;
    enqueue(share, path, replacing.fresh, false);
    enqueue(share, path, replacing.clash, true);
    replacing = null;
  }

  function picked() {
    const input = fileInput;
    if (!input?.files) return;
    startUploads([...input.files]);
    input.value = '';
  }

  const hasFiles = (e: DragEvent) => e.dataTransfer?.types.includes('Files') ?? false;

  function dragEnter(e: DragEvent) {
    if (!canWrite || !hasFiles(e)) return;
    e.preventDefault();
    dragDepth++;
    over = true;
  }
  function dragOver(e: DragEvent) {
    if (canWrite && hasFiles(e)) e.preventDefault();
  }
  function dragLeave() {
    if (--dragDepth <= 0) {
      dragDepth = 0;
      over = false;
    }
  }
  function drop(e: DragEvent) {
    if (!canWrite || !hasFiles(e)) return;
    e.preventDefault();
    dragDepth = 0;
    over = false;
    const files: File[] = [];
    let folders = 0;
    for (const item of e.dataTransfer?.items ?? []) {
      if (item.kind !== 'file') continue;
      if (item.webkitGetAsEntry()?.isDirectory) folders++;
      else {
        const f = item.getAsFile();
        if (f) files.push(f);
      }
    }
    if (folders > 0) toastError('Folders cannot be uploaded yet. Add the files inside them');
    startUploads(files);
  }
</script>

<svelte:window onkeydown={pageKey} />
<svelte:head><title>{title} · PotatoDrive</title></svelte:head>

<div class="page">
  {#if share === null}
    <div class="empty card">
      <h1>No shares yet</h1>
      <p>{session.user?.admin ? 'Publish a folder from your disk to get started.' : 'An administrator has not shared anything with you yet.'}</p>
      {#if session.user?.admin}<a class="btn secondary" href="/access"><Icon name="plus" />Publish a folder</a>{/if}
    </div>
  {:else}
    <div class="page-head">
      <div>
        <nav class="crumbs" aria-label="Location">
          {#if info}<span class="swatch" style:--hue={shareHue(info.id)}></span>{/if}
          <a href={filesHref(share)}>{share}</a>
          {#each crumbs.slice(0, -1) as c, i (i)}
            <Icon name="chevron-right" />
            <a href={filesHref(share, crumbs.slice(0, i + 1).join('/'))}>{c}</a>
          {/each}
        </nav>
        <h1>{title}</h1>
      </div>
      {#if canShare}
        <div class="head-actions">
          <button type="button" class="btn secondary" onclick={() => (linkTarget = { path: path === '' ? '.' : path, dir: true })}>
            <Icon name="link" />Share this folder
          </button>
        </div>
      {/if}
    </div>

    <div class="toolbar">
      {#if chosen.length > 0}
        {@const one = chosen.length === 1 ? chosen[0] : undefined}
        <div class="selbar" role="toolbar" aria-label="Actions for the selection">
          <b>{chosen.length} selected</b>
          {#if one && !one.dir}
            <IconButton icon="download" label="Download" href={api.downloadUrl(share, here(one.name))} download />
          {/if}
          {#if one && canShare}
            <IconButton icon="link" label="Share link" onclick={() => (linkTarget = { path: here(one.name), dir: one.dir })} />
          {/if}
          {#if one && canWrite}
            <IconButton icon="pencil" label="Rename" kbd="F2" onclick={() => (renaming = one)} />
          {/if}
          {#if canWrite}
            <IconButton icon="move" label="Move" onclick={() => (moving = chosen)} />
            <IconButton icon="trash" label="Delete" kbd="Del" onclick={() => (deleting = chosen)} />
          {/if}
          <span class="sp"></span>
          <button type="button" class="btn quiet" onclick={() => (selected = [])}>Clear</button>
        </div>
      {:else}
        {#if canWrite}
          <IconButton icon="folder-plus" label="New folder" bordered onclick={() => (creating = true)} />
          <button type="button" class="btn primary" onclick={() => fileInput?.click()}><Icon name="upload" />Upload</button>
        {/if}
        <input
          class="input"
          type="search"
          placeholder="Filter this folder"
          aria-label="Filter this folder"
          aria-keyshortcuts="/"
          bind:value={filter}
          bind:this={filterInput}
        />
      {/if}
    </div>
    {#if canWrite}
      <input class="sr" type="file" multiple bind:this={fileInput} onchange={picked} tabindex="-1" aria-label="Choose files to upload" />
    {/if}

    {#if error}
      <div class="alert neg" role="alert">
        <Icon name="alert" small /><span>{error}</span>
        <button type="button" class="btn quiet" onclick={() => load()}>Try again</button>
      </div>
    {:else if !loaded}
      {#if loading.slow}
        <div class="card" aria-busy="true"><div class="skel"><i></i></div><div class="skel"><i></i></div><div class="skel"><i></i></div></div>
      {/if}
    {:else}
      <div
        class="dropzone"
        class:over
        data-drop="Drop to upload to {title}"
        role="presentation"
        ondragenter={dragEnter}
        ondragover={dragOver}
        ondragleave={dragLeave}
        ondrop={drop}
      >
        {#if entries.length === 0}
          <div class="card empty">
            <h2>This folder is empty</h2>
            <p>{canWrite ? 'Drop files here, or upload them.' : 'You can view this share but not add to it.'}</p>
            {#if canWrite}<button type="button" class="btn secondary" onclick={() => fileInput?.click()}><Icon name="upload" />Upload files</button>{/if}
          </div>
        {:else if rows.length === 0}
          <div class="card empty">
            <h2>No match</h2>
            <p>Nothing in this folder has “{filter}” in its name.</p>
            <button type="button" class="btn secondary" onclick={() => (filter = '')}>Clear the filter</button>
          </div>
        {:else}
          <div class="card table" role="grid" aria-label="Files in {title}" aria-rowcount={rows.length + 1} bind:this={grid}>
            <div class="tr head" role="row">
              <span class="c1" role="columnheader">
                <button type="button" class="check" role="checkbox" aria-checked={allChosen} aria-label="Select all" onclick={toggleAll}><Icon name="check" /></button>
              </span>
              <span role="columnheader" aria-sort={ariaSort('name')}>
                <button type="button" onclick={() => sortBy('name')}>Name{#if sortKey === 'name'}<Icon name={sortDir === 1 ? 'chevron-up' : 'chevron-down'} />{/if}</button>
              </span>
              <span class="when" role="columnheader" aria-sort={ariaSort('modified')}>
                <button type="button" onclick={() => sortBy('modified')}>Modified{#if sortKey === 'modified'}<Icon name={sortDir === 1 ? 'chevron-up' : 'chevron-down'} />{/if}</button>
              </span>
              <span class="sz" role="columnheader" aria-sort={ariaSort('size')}>
                <button type="button" onclick={() => sortBy('size')}>Size{#if sortKey === 'size'}<Icon name={sortDir === 1 ? 'chevron-up' : 'chevron-down'} />{/if}</button>
              </span>
            </div>
            {#each rows as e, i (e.name)}
              {@const sel = selected.includes(e.name)}
              <div
                class="tr"
                class:sel
                role="row"
                aria-selected={sel}
                aria-rowindex={i + 2}
                data-row={i}
                tabindex={i === focusAt ? 0 : -1}
                onkeydown={(ev) => rowKey(ev, e, i)}
                onfocus={(ev) => ev.target === ev.currentTarget && (focusIndex = i)}
              >
                <span class="c1" role="gridcell">
                  <button type="button" class="check" role="checkbox" aria-checked={sel} aria-label="Select {e.name}" onclick={() => toggle(e.name)}><Icon name="check" /></button>
                </span>
                <span class="name" role="gridcell">
                  {#if e.dir}
                    <a href={filesHref(share, here(e.name))}><Icon name="folder" /><span>{e.name}</span></a>
                  {:else}
                    <a href={api.downloadUrl(share, here(e.name))} download><Icon name="file" /><span>{e.name}</span></a>
                  {/if}
                </span>
                <span class="when" role="gridcell">{formatModified(e.modified)}</span>
                <span class="sz" role="gridcell">{e.dir ? '–' : formatBytes(e.size)}</span>
              </div>
            {/each}
          </div>
          <div class="foot">
            <span>{formatCount(rows.length)} {rows.length === 1 ? 'item' : 'items'}</span>
            <span>{formatBytes(total)}</span>
          </div>
        {/if}
      </div>
    {/if}
  {/if}
</div>

{#if creating}
  <InputDialog
    title="New folder"
    label="Folder name"
    confirmLabel="Create"
    onsubmit={makeFolder}
    oncancel={() => (creating = false)}
  />
{/if}

{#if renaming}
  {@const target = renaming}
  <InputDialog
    title="Rename"
    label="New name"
    initial={target.name}
    confirmLabel="Rename"
    onsubmit={(to) => rename(target, to)}
    oncancel={() => (renaming = null)}
  />
{/if}

{#if moving}
  {@const list = moving}
  <InputDialog
    title={list.length === 1 ? `Move “${list[0]?.name}”` : `Move ${list.length} items`}
    label="To the folder"
    initial={path}
    hint="A path inside {share}, such as reports/archive. Leave it empty for the top folder"
    allowEmpty
    mono
    confirmLabel="Move"
    onsubmit={(dest) => moveAll(list, dest)}
    oncancel={() => (moving = null)}
  />
{/if}

{#if deleting}
  {@const list = deleting}
  <ConfirmDialog
    title={list.length === 1 ? `Delete “${list[0]?.name}”?` : `Delete ${list.length} items?`}
    confirmLabel="Delete"
    danger
    onconfirm={() => removeAll(list)}
    oncancel={() => (deleting = null)}
  >
    {#if list.length > 1}
      <p>{list.slice(0, 5).map((e) => e.name).join(', ')}{list.length > 5 ? ` and ${list.length - 5} more` : ''}</p>
    {/if}
    <p>{list.some((e) => e.dir) ? 'Folders are deleted with everything inside them. ' : ''}This cannot be undone.</p>
  </ConfirmDialog>
{/if}

{#if replacing}
  {@const r = replacing}
  <ConfirmDialog
    title={r.clash.length === 1 ? `Replace “${r.clash[0]?.name}”?` : `Replace ${r.clash.length} files?`}
    confirmLabel="Replace"
    danger
    onconfirm={confirmReplace}
    oncancel={() => (replacing = null)}
  >
    <p>{r.clash.length === 1 ? 'A file with this name is already in this folder.' : `Files with these names are already in this folder: ${r.clash.slice(0, 5).map((f) => f.name).join(', ')}${r.clash.length > 5 ? ` and ${r.clash.length - 5} more` : ''}.`} The new version takes its place, and the old one cannot be recovered.</p>
  </ConfirmDialog>
{/if}

{#if linkTarget !== null && share !== null}
  <ShareSheet {share} path={linkTarget.path} dir={linkTarget.dir} onclose={() => (linkTarget = null)} />
{/if}
