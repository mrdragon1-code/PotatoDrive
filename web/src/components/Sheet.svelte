<script lang="ts">
  import type { Snippet } from 'svelte';
  import IconButton from './IconButton.svelte';
  import { trap } from '../lib/trap';

  let {
    title,
    subtitle = '',
    dismissible = true,
    onclose,
    children,
    footer,
  }: {
    title: string;
    subtitle?: string;
    /** Whether Escape, a click outside and the close button end it. Off while it shows something only once. */
    dismissible?: boolean;
    onclose: () => void;
    children: Snippet;
    footer?: Snippet;
  } = $props();

  const id = $props.id();
</script>

<div class="scrim" onclick={dismissible ? onclose : undefined} role="presentation"></div>
<div class="sheet" role="dialog" aria-modal="true" aria-labelledby="{id}-title" use:trap={dismissible ? onclose : undefined}>
  <header>
    <div>
      <h2 id="{id}-title">{title}</h2>
      {#if subtitle}<div class="path">{subtitle}</div>{/if}
    </div>
    {#if dismissible}<IconButton icon="x" label="Close" kbd="Esc" onclick={onclose} tipLeft />{/if}
  </header>
  <div class="body">{@render children()}</div>
  {#if footer}<footer>{@render footer()}</footer>{/if}
</div>
