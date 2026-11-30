<script lang="ts">
  import type { OverviewShare } from '../lib/api';
  import { squarify } from '../lib/treemap';
  import { shareHue } from '../lib/colors';
  import { formatBytes, formatCount } from '../lib/format';
  import { filesHref } from '../lib/router.svelte';

  let { shares }: { shares: OverviewShare[] } = $props();

  let width = $state(0);
  let height = $state(0);

  const shown = $derived(shares.filter((s) => s.bytes > 0).sort((a, b) => b.bytes - a.bytes));
  const hidden = $derived(shares.filter((s) => s.bytes === 0));
  const rects = $derived(
    squarify(
      shown.map((s) => s.bytes),
      width,
      height,
    ),
  );
  const GAP = 3;
</script>

<div class="map" bind:clientWidth={width} bind:clientHeight={height}>
  {#each shown as s, i (s.id)}
    {@const r = rects[i]}
    {#if r}
      {@const w = Math.max(r.w - GAP, 0)}
      {@const h = Math.max(r.h - GAP, 0)}
      {@const small = w < 120 || h < 64}
      {@const tiny = w <= 40 || h <= 28}
      {@const label = `${s.name}, ${formatBytes(s.bytes)}, ${formatCount(s.files)} files`}
      {#if s.level}
        <a
          class="block"
          class:small
          class:tiny
          href={filesHref(s.name)}
          title={label}
          aria-label={label}
          style:left="{r.x}px"
          style:top="{r.y}px"
          style:width="{w}px"
          style:height="{h}px"
          style:--hue={shareHue(s.id)}
        >
          {#if !tiny}<b>{s.name}</b>{/if}
          {#if w > 56 && h > 44}<span>{formatBytes(s.bytes)}</span>{/if}
        </a>
      {:else}
        <div
          class="block"
          class:small
          class:tiny
          role="img"
          title={label}
          aria-label={label}
          style:left="{r.x}px"
          style:top="{r.y}px"
          style:width="{w}px"
          style:height="{h}px"
          style:--hue={shareHue(s.id)}
        >
          {#if !tiny}<b>{s.name}</b>{/if}
          {#if w > 56 && h > 44}<span>{formatBytes(s.bytes)}</span>{/if}
        </div>
      {/if}
    {/if}
  {/each}
</div>
{#if hidden.length > 0}
  <p class="sub overview-note">
    Not shown: {hidden.map((s) => s.name).join(', ')}. {hidden.some((s) => !s.measured) ? 'Some are still being measured.' : 'They are empty.'}
  </p>
{/if}

<style>
  .overview-note {
    margin-top: 12px;
    font-size: 13px;
  }
</style>
