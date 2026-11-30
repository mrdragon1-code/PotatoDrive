import { toast, toastError } from './toast.svelte';

/** Puts text on the clipboard and says so; says how to do it by hand when the browser refuses. */
export async function copyText(text: string, what: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    toast(`${what} copied`);
  } catch {
    toastError(`${what} could not be copied. Select it and copy it by hand`);
  }
}
