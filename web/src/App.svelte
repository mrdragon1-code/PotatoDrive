<script lang="ts">
  import { onMount } from 'svelte';
  import Shell from './components/Shell.svelte';
  import Toasts from './components/Toasts.svelte';
  import Login from './screens/Login.svelte';
  import Overview from './screens/Overview.svelte';
  import Files from './screens/Files.svelte';
  import Security from './screens/Security.svelte';
  import Access from './screens/Access.svelte';
  import PublicLink from './screens/PublicLink.svelte';
  import { router, navigate } from './lib/router.svelte';
  import { boot, requireSignIn, session } from './lib/session.svelte';

  const route = $derived(router.route);

  onMount(boot);

  // Screens other than the sign-in page and public links need a session.
  $effect(() => {
    if (!session.ready) return;
    if (!session.user && route.name !== 'login' && route.name !== 'public') requireSignIn();
    else if (session.user && route.name === 'login') navigate('/', true);
  });

  // After a screen change, keyboard and screen reader users start at its top.
  let first = true;
  $effect(() => {
    void router.route;
    if (first) {
      first = false;
      return;
    }
    document.getElementById('main')?.focus({ preventScroll: true });
  });
</script>

<a class="skip" href="#main">Skip to content</a>
{#if route.name === 'public'}
  <PublicLink token={route.token} />
{:else if !session.ready}
  <div aria-busy="true"></div>
{:else if route.name === 'login'}
  <Login />
{:else if session.user}
  <Shell>
    {#if route.name === 'overview'}
      <Overview />
    {:else if route.name === 'files'}
      <Files share={route.share} path={route.path} />
    {:else if route.name === 'security'}
      <Security />
    {:else if route.name === 'access' && session.user.admin}
      <Access tab={route.tab} shareId={route.shareId} />
    {:else}
      <div class="page">
        <div class="empty">
          <h1>Nothing here</h1>
          <p>There is no page at this address.</p>
          <a class="btn secondary" href="/">Go to the overview</a>
        </div>
      </div>
    {/if}
  </Shell>
{/if}
<Toasts />
