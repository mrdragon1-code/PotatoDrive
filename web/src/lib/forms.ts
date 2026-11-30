import type { FullAutoFill } from 'svelte/elements';

/** One field of a FormDialog. */
export interface FieldSpec {
  name: string;
  label: string;
  type?: 'text' | 'password' | 'textarea' | 'select';
  /** What the field starts with; read once, when the dialog opens. */
  value?: string;
  hint?: string;
  mono?: boolean;
  autocomplete?: FullAutoFill;
  /** The dialog can be sent with this field empty. */
  optional?: boolean;
  /** The choices of a select. */
  options?: { value: string; label: string }[];
  /** What a select with no choice yet says, such as "Choose a person". */
  placeholder?: string;
}
