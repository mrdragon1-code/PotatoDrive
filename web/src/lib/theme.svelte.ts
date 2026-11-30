export type ThemePref = 'system' | 'light' | 'dark';

const KEY = 'pd-theme';

function read(): ThemePref {
  try {
    const v = localStorage.getItem(KEY);
    if (v === 'light' || v === 'dark') return v;
  } catch {
    // storage can be blocked; the system theme is the default
  }
  return 'system';
}

export const theme = $state<{ pref: ThemePref }>({ pref: read() });

function apply(): void {
  const root = document.documentElement;
  if (theme.pref === 'system') root.removeAttribute('data-theme');
  else root.dataset.theme = theme.pref;
}

export function startTheme(): void {
  apply();
}

const order: ThemePref[] = ['system', 'light', 'dark'];

/** Moves to the next choice: system, light, dark. */
export function cycleTheme(): void {
  theme.pref = order[(order.indexOf(theme.pref) + 1) % order.length] ?? 'system';
  apply();
  try {
    if (theme.pref === 'system') localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, theme.pref);
  } catch {
    // the choice then lasts until the page closes
  }
}
