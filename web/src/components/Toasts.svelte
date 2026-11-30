<script lang="ts">
  import Icon from './Icon.svelte';
  import { toasts, dismiss, hold, resume } from '../lib/toast.svelte';

  const good = $derived(toasts.list.filter((t) => !t.bad));
  const bad = $derived(toasts.list.filter((t) => t.bad));
</script>

<!-- Two lanes that are always in the page, so what lands in them is announced:
     politely for news, at once for what went wrong. A toast waits while it is
     pointed at or focused. -->
{#snippet lane(list: typeof toasts.list)}
  {#each list as t (t.id)}
    <div class="toast" class:neg={t.bad} onmouseenter={() => hold(t.id)} onmouseleave={() => resume(t.id)} onfocusin={() => hold(t.id)} onfocusout={() => resume(t.id)} role="presentation">
      <span>{t.message}</span>
      <button type="button" class="ibtn" aria-label="Dismiss" onclick={() => dismiss(t.id)}><Icon name="x" small /></button>
    </div>
  {/each}
{/snippet}

<div class="toasts">
  <div class="lane" role="status" aria-live="polite">{@render lane(good)}</div>
  <div class="lane" aria-live="assertive">{@render lane(bad)}</div>
</div>
