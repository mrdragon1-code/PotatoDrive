<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from './Icon.svelte';
  import { trap } from '../lib/trap';
  import { messageOf } from '../lib/toast.svelte';

  let {
    title,
    confirmLabel,
    danger = false,
    dismissible = true,
    onconfirm,
    oncancel,
    children,
  }: {
    title: string;
    confirmLabel: string;
    danger?: boolean;
    /**
     * Whether Escape, a click outside and a Cancel button close the dialog.
     * Off for something shown only once, such as a new token, which only the
     * button that says it has been copied may close.
     */
    dismissible?: boolean;
    onconfirm: () => Promise<void>;
    oncancel: () => void;
    children: Snippet;
  } = $props();

  const id = $props.id();
  let busy = $state(false);
  let error = $state('');

  async function confirm() {
    busy = true;
    error = '';
    try {
      await onconfirm();
    } catch (e) {
      error = messageOf(e);
      busy = false;
    }
  }
</script>

<div class="dialog-wrap">
  <div class="scrim" onclick={dismissible ? oncancel : undefined} role="presentation"></div>
  <div
    class="dialog"
    role="alertdialog"
    aria-modal="true"
    aria-labelledby="{id}-title"
    aria-describedby="{id}-body"
    use:trap={dismissible ? oncancel : undefined}
  >
    <h2 id="{id}-title">{title}</h2>
    <div id="{id}-body">{@render children()}</div>
    {#if error}
      <div class="alert neg" role="alert"><Icon name="alert" small /><span>{error}</span></div>
    {/if}
    <div class="actions">
      {#if dismissible}
        <!-- A destructive action starts on Cancel, so a stray Enter does no harm. -->
        <button type="button" class="btn quiet" onclick={oncancel} disabled={busy} data-autofocus={danger ? '' : undefined}>Cancel</button>
      {/if}
      <button
        type="button"
        class="btn"
        class:primary={!danger}
        class:danger
        class:solid={danger}
        onclick={confirm}
        disabled={busy}
        data-autofocus={danger ? undefined : ''}
      >
        {confirmLabel}
      </button>
    </div>
  </div>
</div>
