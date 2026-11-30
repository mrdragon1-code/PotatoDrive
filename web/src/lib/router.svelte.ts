// A small router on the History API. The server answers every screen path
// with the same page, so a reload or a pasted link lands on the right screen.

export type Route =
  | { name: 'login' }
  | { name: 'overview' }
  | { name: 'files'; share: string | null; path: string }
  | { name: 'security' }
  | { name: 'access'; tab: 'shares' | 'people' | 'groups' | 'audit'; shareId: number | null }
  | { name: 'public'; token: string }
  | { name: 'notfound' };

const decode = (s: string): string | null => {
  try {
    return decodeURIComponent(s);
  } catch {
    return null;
  }
};

export function parse(pathname: string): Route {
  const parts = pathname.split('/').filter((p) => p !== '');
  const [head, ...rest] = parts;
  switch (head) {
    case undefined:
      return { name: 'overview' };
    case 'login':
      return { name: 'login' };
    case 'security':
      return { name: 'security' };
    case 'files': {
      if (rest.length === 0) return { name: 'files', share: null, path: '' };
      const segs = rest.map(decode);
      if (segs.some((s) => s === null || s === '' || s === '.' || s === '..')) return { name: 'notfound' };
      const [share, ...path] = segs as string[];
      return { name: 'files', share: share ?? null, path: path.join('/') };
    }
    case 'access': {
      const [tab, id] = rest;
      if (tab === undefined) return { name: 'access', tab: 'shares', shareId: null };
      if (tab === 'shares') {
        const n = id === undefined ? null : Number(id);
        if (n !== null && !(Number.isInteger(n) && n > 0)) return { name: 'notfound' };
        return { name: 'access', tab: 'shares', shareId: n };
      }
      if (tab === 'people' || tab === 'groups' || tab === 'audit') return { name: 'access', tab, shareId: null };
      return { name: 'notfound' };
    }
    case 's': {
      const token = rest.length === 1 ? decode(rest[0] ?? '') : null;
      return token ? { name: 'public', token } : { name: 'notfound' };
    }
    default:
      return { name: 'notfound' };
  }
}

export const router = $state<{ route: Route }>({ route: parse(location.pathname) });

export function navigate(to: string, replace = false): void {
  if (to === location.pathname + location.search) return;
  if (replace) history.replaceState(null, '', to);
  else history.pushState(null, '', to);
  router.route = parse(location.pathname);
  window.scrollTo(0, 0);
}

export const filesHref = (share: string, path = ''): string =>
  `/files/${encodeURIComponent(share)}${path === '' ? '' : '/' + path.split('/').map(encodeURIComponent).join('/')}`;

export function startRouter(): void {
  window.addEventListener('popstate', () => {
    router.route = parse(location.pathname);
  });
  // Links inside the app change the screen without reloading the page.
  document.addEventListener('click', (e) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    const a = (e.target as Element | null)?.closest('a');
    if (!a || a.target || a.hasAttribute('download') || a.getAttribute('href')?.startsWith('#')) return;
    const url = new URL(a.href, location.href);
    if (url.origin !== location.origin || url.pathname.startsWith('/api/') || url.pathname.startsWith('/dav/')) return;
    e.preventDefault();
    navigate(url.pathname + url.search);
  });
}
