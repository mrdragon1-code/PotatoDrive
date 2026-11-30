export interface Toast {
  id: number;
  message: string;
  bad: boolean;
}

export const toasts = $state<{ list: Toast[] }>({ list: [] });

let next = 1;
const timers = new Map<number, ReturnType<typeof setTimeout>>();

function arm(id: number, ms: number): void {
  clearTimeout(timers.get(id));
  timers.set(id, setTimeout(() => dismiss(id), ms));
}

function add(message: string, bad: boolean): void {
  const id = next++;
  toasts.list.push({ id, message, bad });
  arm(id, bad ? 9000 : 5000);
}

export const toast = (message: string): void => add(message, false);
export const toastError = (message: string): void => add(message, true);

/** Stops a toast from going away while someone is reading it or pointing at it. */
export function hold(id: number): void {
  clearTimeout(timers.get(id));
  timers.delete(id);
}

/** Lets a held toast go away after a short while. */
export function resume(id: number): void {
  arm(id, 3000);
}

export function dismiss(id: number): void {
  hold(id);
  const i = toasts.list.findIndex((t) => t.id === id);
  if (i >= 0) toasts.list.splice(i, 1);
}

/** Removes every toast, as when someone signs out and the next person must not see them. */
export function clearToasts(): void {
  for (const id of [...timers.keys()]) hold(id);
  toasts.list = [];
}

/** Message of anything thrown, for showing to a person. */
export function messageOf(e: unknown): string {
  return e instanceof Error ? e.message : 'Something went wrong. Try again';
}
