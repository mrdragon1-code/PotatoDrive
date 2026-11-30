<script lang="ts">
  import Icon from '../components/Icon.svelte';
  import StorageMap from '../components/StorageMap.svelte';
  import { api, type Overview } from '../lib/api';
  import { session } from '../lib/session.svelte';
  import { formatBytes, formatCount, splitBytes } from '../lib/format';
  import { details, sentence } from '../lib/activity';
  import { Loading } from '../lib/loading.svelte';
  import { messageOf } from '../lib/toast.svelte';

  let data = $state<Overview | null>(null);
  let error = $state('');
  const loading = new Loading();

  function load(signal?: AbortSignal) {
    loading.start();
    error = '';
    api
      .overview(signal)
      .then((d) => (data = d))
      .catch((e) => {
        if (!signal?.aborted) error = messageOf(e);
      })
      .finally(() => loading.stop());
  }

  $effect(() => {
    const ctl = new AbortController();
    load(ctl.signal);
    return () => ctl.abort();
  });

  const admin = $derived(!!session.user?.admin);
  const names = $derived(new Map((data?.shares ?? []).map((s) => [s.id, s.name])));
  const totalFiles = $derived((data?.shares ?? []).reduce((n, s) => n + s.files, 0));
  const percent = $derived(
    data && data.capacityBytes > 0 ? Math.min(100, Math.round((data.usedBytes / data.capacityBytes) * 100)) : 0,
  );

  function change(d: number | undefined): string {
    if (d === undefined) return `${formatCount(totalFiles)} ${totalFiles === 1 ? 'file' : 'files'}`;
    if (d === 0) return 'No change since last week';
    return `${formatBytes(Math.abs(d))} ${d > 0 ? 'more' : 'less'} than last week`;
  }
</script>

<svelte:head><title>Overview · PotatoDrive</title></svelte:head>

<div class="page">
  <div class="page-head"><h1>Overview</h1></div>

  {#if error}
    <div class="alert neg" role="alert">
      <Icon name="alert" small /><span>{error}</span>
      <button type="button" class="btn quiet" onclick={() => load()}>Try again</button>
    </div>
  {:else if data}
    {@const used = splitBytes(data.usedBytes)}
    <div class="stats" class:two={!admin}>
      <div class="card stat">
        <div class="k" id="k-used">Used space</div>
        <div class="v" role="group" aria-labelledby="k-used">
          {used.value}<small>{used.unit}</small>
          {#if data.capacityBytes > 0}<small>of {formatBytes(data.capacityBytes)}</small>{/if}
        </div>
        <div class="d">{change(data.usedDeltaWeek)}</div>
        {#if data.capacityBytes > 0}
          <div class="bar" role="meter" aria-label="Disk in use" aria-valuemin="0" aria-valuemax="100" aria-valuenow={percent}>
            <i style:width="{percent}%"></i>
          </div>
        {/if}
      </div>
      <div class="card stat">
        <div class="k" id="k-shares">Shares</div>
        <div class="v" role="group" aria-labelledby="k-shares">{data.shares.length}</div>
        <div class="d">
          {data.sharesNewMonth === 0 ? 'None added in the last 30 days' : `${data.sharesNewMonth} added in the last 30 days`}
        </div>
      </div>
      {#if admin}
        <div class="card stat">
          <div class="k" id="k-people">Signed in now</div>
          <div class="v" role="group" aria-labelledby="k-people">{data.signedIn ?? 0}<small>{data.signedIn === 1 ? 'person' : 'people'}</small></div>
          <div class="d">Everyone with a session that has not ended</div>
        </div>
      {/if}
    </div>

    <div class="grid2">
      <section class="card pad" aria-labelledby="h-map">
        <div class="card-head">
          <h2 id="h-map">Space by share</h2>
          <span class="meta">{formatBytes(data.usedBytes)}{data.capacityBytes > 0 ? ` of ${formatBytes(data.capacityBytes)}` : ''}</span>
        </div>
        {#if data.shares.length === 0}
          <div class="empty">
            <h3>No shares yet</h3>
            <p>{admin ? 'Publish a folder from your disk to get started.' : 'An administrator has not shared anything with you yet.'}</p>
            {#if admin}<a class="btn secondary" href="/access"><Icon name="plus" />Publish a folder</a>{/if}
          </div>
        {:else}
          <StorageMap shares={data.shares} />
        {/if}
      </section>

      <section class="card pad" aria-labelledby="h-activity">
        <div class="card-head">
          <h2 id="h-activity">Recent activity</h2>
          {#if admin}<a class="link" href="/access/audit">Open audit log</a>{/if}
        </div>
        {#if data.activity.length === 0}
          <p class="sub">Nothing has happened yet.</p>
        {:else}
          <div class="activity">
            {#each data.activity as a, i (a.at + i)}
              {@const s = sentence(a, names)}
              <div class="act">
                <span class="dot" class:neg={s.bad}></span>
                <div>
                  <p>{s.text}</p>
                  <small>{details(a)}</small>
                </div>
              </div>
            {/each}
          </div>
        {/if}
      </section>
    </div>
  {:else if loading.slow}
    <div class="card" aria-busy="true"><div class="skel"><i></i></div><div class="skel"><i></i></div><div class="skel"><i></i></div></div>
  {/if}
</div>
