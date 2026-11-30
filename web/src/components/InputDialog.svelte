<script lang="ts">
  import type { FullAutoFill } from 'svelte/elements';
  import FormDialog from './FormDialog.svelte';

  let {
    title,
    label,
    initial = '',
    type = 'text',
    hint = '',
    confirmLabel,
    mono = false,
    allowEmpty = false,
    autocomplete = 'off',
    onsubmit,
    oncancel,
  }: {
    title: string;
    label: string;
    /** The text the field starts with; it is read once, when the dialog opens. */
    initial?: string;
    type?: 'text' | 'password';
    hint?: string;
    confirmLabel: string;
    mono?: boolean;
    /** Whether an empty answer may be sent. */
    allowEmpty?: boolean;
    autocomplete?: FullAutoFill;
    onsubmit: (value: string) => Promise<void>;
    oncancel: () => void;
  } = $props();
</script>

<FormDialog
  {title}
  {confirmLabel}
  fields={[{ name: 'value', label, type, value: initial, hint, mono, autocomplete, optional: allowEmpty }]}
  onsubmit={(v) => onsubmit(v['value'] ?? '')}
  {oncancel}
/>
