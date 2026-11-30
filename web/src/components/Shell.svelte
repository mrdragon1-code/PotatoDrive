<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from './Icon.svelte';
  import IconButton from './IconButton.svelte';
  import Doors from './Doors.svelte';
  import UploadCard from './UploadCard.svelte';
  import { router, filesHref } from '../lib/router.svelte';
  import { session, signOut } from '../lib/session.svelte';
  import { theme, cycleTheme } from '../lib/theme.svelte';
  import { trapWhen } from '../lib/trap';
  import { initial } from '../lib/format';
  import { shareHue } from '../lib/colors';

  let { children }: { children: Snippet } = $props();

  let open = $state(false);
  const route = $derived(router.route);

  // The drawer closes when the screen changes.
  $effect(() => {
    void router.route;
    open = false;
  });

  const themeIcon = $derived(theme.pref === 'light' ? 'sun' : theme.pref === 'dark' ? 'moon' : 'monitor');
  const themeLabel = $derived(`Theme: ${theme.pref}`);
  const user = $derived(session.user);
</script>

<div class="app">
  <header class="topbar">
    <div class="brand">
      <svg class="mark" viewBox="0 0 20 20" aria-hidden="true"><ellipse cx="10" cy="10" rx="8.5" ry="6.5" transform="rotate(-18 10 10)" /></svg>
      PotatoDrive
    </div>
    <IconButton icon="menu" label="Menu" onclick={() => (open = true)} tipLeft />
  </header>

  {#if open}<div class="drawer-scrim" onclick={() => (open = false)} role="presentation"></div>{/if}

  <aside class="side" class:open use:trapWhen={{ active: open, onEscape: () => (open = false) }} aria-label="Main">
    <div class="brand">
      <svg class="mark" viewBox="0 0 20 20" aria-hidden="true"><ellipse cx="10" cy="10" rx="8.5" ry="6.5" transform="rotate(-18 10 10)" /></svg>
      PotatoDrive
    </div>

    <nav class="nav" style:margin-top="24px" aria-label="Overview">
      <a href="/" aria-current={route.name === 'overview' ? 'page' : undefined}><Icon name="home" />Overview</a>
    </nav>

    <div class="nav-label" id="nav-shares">Shares</div>
    <nav class="nav" aria-labelledby="nav-shares">
      {#each session.shares as s (s.id)}
        <a
          href={filesHref(s.name)}
          aria-current={route.name === 'files' && route.share === s.name ? 'page' : undefined}
        >
          <span class="swatch" style:--hue={shareHue(s.id)}></span>
          <span class="name">{s.name}</span>
        </a>
      {:else}
        <span class="sub nav-empty">No shares yet</span>
      {/each}
    </nav>

    <div class="nav-label" id="nav-account">Account</div>
    <nav class="nav" aria-labelledby="nav-account">
      <a href="/security" aria-current={route.name === 'security' ? 'page' : undefined}><Icon name="shield" />Security</a>
    </nav>

    {#if user?.admin}
      <div class="nav-label" id="nav-admin">Administration</div>
      <nav class="nav" aria-labelledby="nav-admin">
        <a href="/access" aria-current={route.name === 'access' ? 'page' : undefined}><Icon name="users" />Access</a>
      </nav>
    {/if}

    <div class="grow"></div>
    <Doors />
    <div class="me">
      <div class="avatar" aria-hidden="true">{initial(user?.name ?? '')}</div>
      <div class="who">
        <b>{user?.name}</b>
        <span>{user?.admin ? 'Administrator' : 'Member'}</span>
      </div>
      <IconButton icon={themeIcon} label={themeLabel} onclick={cycleTheme} />
      <IconButton icon="log-out" label="Sign out" onclick={signOut} tipLeft />
    </div>
  </aside>

  <main class="main" id="main" tabindex="-1">{@render children()}</main>
</div>
<UploadCard />

<style>
  .nav-empty {
    padding: 0 8px;
    font-size: 13px;
  }
</style>
