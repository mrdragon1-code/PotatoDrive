<script lang="ts">
  import Icon from './Icon.svelte';
  import { trap } from '../lib/trap';
  import { messageOf } from '../lib/toast.svelte';
  import type { FieldSpec } from '../lib/forms';

  let {
    title,
    intro = '',
    confirmLabel,
    danger = false,
    fields,
    onsubmit,
    oncancel,
  }: {
    title: string;
    /** A sentence above the fields. */
    intro?: string;
    confirmLabel: string;
    danger?: boolean;
    fields: FieldSpec[];
    onsubmit: (values: Record<string, string>) => Promise<void>;
    oncancel: () => void;
  } = $props();

  const id = $props.id();
  // svelte-ignore state_referenced_locally
  let values = $state<Record<string, string>>(Object.fromEntries(fields.map((f) => [f.name, f.value ?? ''])));
  let busy = $state(false);
  let error = $state('');
  // A name of only spaces is empty once trimmed, so it does not count. A
  // password is taken as typed, spaces included.
  const filled = (f: FieldSpec) => ((f.type === 'password' ? values[f.name] : values[f.name]?.trim()) ?? '') !== '';
  const ready = $derived(fields.every((f) => f.optional || filled(f)));

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = '';
    try {
      await onsubmit({ ...values });
    } catch (err) {
      error = messageOf(err);
      busy = false;
    }
  }
</script>

<div class="dialog-wrap">
  <div class="scrim" onclick={oncancel} role="presentation"></div>
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="{id}-title" use:trap={oncancel}>
    <h2 id="{id}-title">{title}</h2>
    {#if intro}<p>{intro}</p>{/if}
    <form onsubmit={submit}>
      {#each fields as f, i (f.name)}
        <div class="field">
          <label for="{id}-{f.name}">{f.label}</label>
          {#if f.type === 'select'}
            <div class="select">
              <select
                id="{id}-{f.name}"
                class="input"
                bind:value={values[f.name]}
                aria-describedby={f.hint ? `${id}-${f.name}-hint` : undefined}
                data-autofocus={i === 0 ? '' : undefined}
              >
                {#if f.placeholder}<option value="" disabled>{f.placeholder}</option>{/if}
                {#each f.options ?? [] as o (o.value)}<option value={o.value}>{o.label}</option>{/each}
              </select>
              <Icon name="chevron-down" small />
            </div>
          {:else if f.type === 'textarea'}
            <textarea
              id="{id}-{f.name}"
              class="input"
              class:mono={f.mono}
              rows="4"
              spellcheck="false"
              bind:value={values[f.name]}
              aria-describedby={f.hint ? `${id}-${f.name}-hint` : undefined}
              data-autofocus={i === 0 ? '' : undefined}
            ></textarea>
          {:else}
            <input
              id="{id}-{f.name}"
              class="input"
              class:mono={f.mono}
              type={f.type ?? 'text'}
              autocomplete={f.autocomplete ?? 'off'}
              bind:value={values[f.name]}
              aria-describedby={f.hint ? `${id}-${f.name}-hint` : undefined}
              data-autofocus={i === 0 ? '' : undefined}
            />
          {/if}
          {#if f.hint}<span class="hint" id="{id}-{f.name}-hint">{f.hint}</span>{/if}
        </div>
      {/each}
      {#if error}
        <div class="alert neg" role="alert"><Icon name="alert" small /><span>{error}</span></div>
      {/if}
      <div class="actions">
        <button type="button" class="btn quiet" onclick={oncancel} disabled={busy}>Cancel</button>
        <button type="submit" class="btn" class:primary={!danger} class:danger class:solid={danger} disabled={busy || !ready}>{confirmLabel}</button>
      </div>
    </form>
  </div>
</div>
