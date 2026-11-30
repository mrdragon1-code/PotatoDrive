<script lang="ts">
  import Icon from './Icon.svelte';
  import { uploads, cancel, clearFinished } from '../lib/uploads.svelte';
  import { formatBytes } from '../lib/format';

  const items = $derived(uploads.items);
  const finished = $derived(items.some((i) => i.state !== 'queued' && i.state !== 'uploading'));
  const pct = (sent: number, size: number) => (size === 0 ? 100 : Math.min(100, Math.floor((sent / size) * 100)));
</script>

{#if items.length > 0}
  <section class="upload" aria-label="Uploads">
    {#each items as item (item.id)}
      <div class="item">
        <div class="top">
          <Icon name={item.state === 'done' ? 'check' : 'upload'} />
          <b title={item.path}>{item.name}</b>
          {#if item.state === 'queued' || item.state === 'uploading'}
            <button type="button" class="ibtn" aria-label="Cancel upload of {item.name}" onclick={() => cancel(item.id)}>
              <Icon name="x" small />
            </button>
          {/if}
        </div>
        {#if item.state === 'uploading' || item.state === 'queued'}
          <div
            class="bar"
            role="progressbar"
            aria-label="Upload of {item.name}"
            aria-valuemin="0"
            aria-valuemax="100"
            aria-valuenow={pct(item.sent, item.size)}
          >
            <i style:width="{pct(item.sent, item.size)}%"></i>
          </div>
          <div class="meta">
            <span class="m">{formatBytes(item.sent)} of {formatBytes(item.size)}</span>
            <span>{item.state === 'queued' ? 'Waiting' : item.retrying ? 'Connection lost, trying again' : 'Picks up where it stopped if interrupted'}</span>
          </div>
        {:else}
          <div class="meta">
            <span class="m">{formatBytes(item.size)}</span>
            {#if item.state === 'done'}<span>Uploaded</span>
            {:else if item.state === 'cancelled'}<span>Cancelled</span>
            {:else}<span class="bad" role="alert">{item.error}</span>{/if}
          </div>
        {/if}
      </div>
    {/each}
    {#if finished}
      <div class="meta"><button type="button" class="btn quiet" onclick={clearFinished}>Clear finished</button></div>
    {/if}
  </section>
{/if}
