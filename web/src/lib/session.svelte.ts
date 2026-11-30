import { api, ApiError, setSignedOutHandler, type ServerInfo, type ShareAccess, type User } from './api';
import { navigate, router } from './router.svelte';
import { cancelAll } from './uploads.svelte';
import { clearToasts, toastError } from './toast.svelte';

export const session = $state<{
  ready: boolean;
  user: User | null;
  server: ServerInfo | null;
  shares: ShareAccess[];
  /** Where to go after signing in: the screen that asked for it. */
  returnTo: string | null;
}>({ ready: false, user: null, server: null, shares: [], returnTo: null });

/**
 * A path of this site that is safe to go back to. "//host/x" and "/\host" are
 * addresses of other sites, and history.replaceState refuses them anyway.
 */
function ownPath(p: string): string | null {
  return /^\/(?![/\\])/.test(p) ? p : null;
}

/** Finds out who is signed in, and what this server offers. */
export async function boot(): Promise<void> {
  const [me, server] = await Promise.allSettled([api.me(), api.server()]);
  if (server.status === 'fulfilled') session.server = server.value;
  if (me.status === 'fulfilled') {
    session.user = me.value.user;
    await refreshShares();
  }
  session.ready = true;
}

export async function refreshShares(): Promise<void> {
  try {
    session.shares = await api.shares();
  } catch {
    // The screens that show shares report their own failures.
  }
}

export async function signedIn(user: User): Promise<void> {
  session.user = user;
  await refreshShares();
  const to = (session.returnTo && ownPath(session.returnTo)) ?? '/';
  session.returnTo = null;
  navigate(to, true);
}

export async function signOut(): Promise<void> {
  // First, while the session still works, so the server can drop the pieces
  // of uploads that were under way.
  await cancelAll();
  try {
    await api.logout();
  } catch (e) {
    // If the server could not be reached the session is still open there, so
    // saying "signed out" would be untrue. A refusal (401) means it is over.
    if (e instanceof ApiError && (e.status === 0 || e.status >= 500)) {
      toastError('Could not sign out: the server did not answer. Try again');
      return;
    }
  }
  // Leaving on purpose is not an interruption: the next sign-in starts at the overview.
  session.returnTo = null;
  ended(false);
}

/** Sends someone who is not signed in to the sign-in screen, remembering where they were going. */
export function requireSignIn(): void {
  if (router.route.name !== 'login') session.returnTo = ownPath(location.pathname + location.search);
  navigate('/login', true);
}

/** Forgets the user and goes to the sign-in screen, remembering the screen for the next sign-in if asked. */
function ended(remember: boolean): void {
  session.user = null;
  session.shares = [];
  // Whoever signs in next in this tab must not find the last person's
  // uploads running or their messages on the screen. When the session has
  // already ended the server may refuse to cancel what was half sent; it
  // sweeps abandoned uploads after a day.
  void cancelAll();
  clearToasts();
  if (router.route.name === 'public' || router.route.name === 'login') return;
  if (remember && session.returnTo === null) session.returnTo = ownPath(location.pathname + location.search);
  navigate('/login', true);
}

// The server said the session is over: an expiry or a sign-out from elsewhere.
setSignedOutHandler(() => ended(true));
