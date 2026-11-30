<script lang="ts">
  import Icon from './Icon.svelte';
  import type { IconName } from '../lib/icons';

  let {
    icon,
    label,
    kbd = '',
    onclick,
    href,
    download = false,
    disabled = false,
    bordered = false,
    tipLeft = false,
    pressed,
  }: {
    icon: IconName;
    label: string;
    kbd?: string;
    onclick?: (e: MouseEvent) => void;
    href?: string;
    download?: boolean;
    disabled?: boolean;
    bordered?: boolean;
    tipLeft?: boolean;
    pressed?: boolean;
  } = $props();
</script>

{#snippet inner()}
  <Icon name={icon} />
  <span class="tip" aria-hidden="true">{label}{#if kbd}<kbd>{kbd}</kbd>{/if}</span>
{/snippet}

{#if href && !disabled}
  <a class="ibtn" class:bordered class:tip-left={tipLeft} {href} download={download ? '' : undefined} aria-label={label}>
    {@render inner()}
  </a>
{:else}
  <button
    type="button"
    class="ibtn"
    class:bordered
    class:tip-left={tipLeft}
    {disabled}
    aria-label={label}
    aria-pressed={pressed}
    {onclick}
  >
    {@render inner()}
  </button>
{/if}
