<script lang="ts">
  import Icon from '../components/Icon.svelte';
  import { api, ApiError } from '../lib/api';
  import { session, signedIn } from '../lib/session.svelte';
  import { getPasskey, passkeyProblem, passkeysSupported } from '../lib/webauthn';

  let name = $state('');
  let password = $state('');
  let code = $state('');
  let needCode = $state(false);
  let busy = $state(false);
  let error = $state('');
  let codeInput: HTMLInputElement | undefined = $state();

  const server = $derived(session.server);
  const canPasskey = $derived(!!server?.passkeys && passkeysSupported());

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = '';
    try {
      const { user } = await api.login(name.trim(), password, code.trim());
      password = '';
      await signedIn(user);
    } catch (err) {
      if (err instanceof ApiError && err.code === 'second_factor_required') {
        needCode = true;
        queueMicrotask(() => codeInput?.focus());
      } else {
        error = err instanceof Error ? err.message : 'Something went wrong. Try again';
        if (needCode) code = '';
      }
    } finally {
      busy = false;
    }
  }

  async function withPasskey() {
    busy = true;
    error = '';
    try {
      const begun = await api.passkeyLoginBegin();
      const response = await getPasskey(begun.options);
      const { user } = await api.passkeyLoginFinish(begun.ceremony, response);
      await signedIn(user);
    } catch (err) {
      error = err instanceof ApiError ? err.message : passkeyProblem(err);
    } finally {
      busy = false;
    }
  }

  const halves = (fp: string): string[] => {
    const parts = fp.split(':');
    const mid = Math.ceil(parts.length / 2);
    return [parts.slice(0, mid).join(':'), parts.slice(mid).join(':')];
  };
</script>

<div class="login">
  <div class="form-side">
    <div class="brand">
      <svg class="mark" viewBox="0 0 20 20" aria-hidden="true"><ellipse cx="10" cy="10" rx="8.5" ry="6.5" transform="rotate(-18 10 10)" /></svg>
      PotatoDrive
    </div>
    <div class="center">
      <div class="box">
        <h1>Sign in</h1>
        <p class="lede">to {server?.name ?? location.hostname}</p>
        <form onsubmit={submit}>
          <div class="field">
            <label for="login-name">Name</label>
            <input id="login-name" class="input" bind:value={name} autocomplete="username" autocapitalize="none" spellcheck="false" required />
          </div>
          <div class="field">
            <label for="login-password">Password</label>
            <input id="login-password" class="input" type="password" bind:value={password} autocomplete="current-password" required />
          </div>
          {#if needCode}
            <div class="field">
              <label for="login-code">Code</label>
              <input
                id="login-code"
                class="input mono"
                bind:this={codeInput}
                bind:value={code}
                inputmode="numeric"
                autocomplete="one-time-code"
                aria-describedby="login-code-hint"
                required
              />
              <span class="hint" id="login-code-hint">The 6 digits from your authenticator app, or one of your recovery codes</span>
            </div>
          {/if}
          {#if error}
            <div class="alert neg" role="alert"><Icon name="alert" small /><span>{error}</span></div>
          {/if}
          <button type="submit" class="btn primary lg full" disabled={busy}>{needCode ? 'Verify and sign in' : 'Sign in'}</button>
        </form>
        {#if canPasskey}
          <div class="alt">
            <button type="button" class="btn secondary lg full" onclick={withPasskey} disabled={busy}>
              <Icon name="key" />Sign in with a passkey
            </button>
          </div>
        {/if}
        <p class="help">Lost your password? An administrator can reset it</p>
      </div>
    </div>
  </div>

  <div class="server">
    {#if server}
      <div class="server-card">
        <span class="label">This server</span>
        <dl class="dl">
          <div class="r"><dt>Address</dt><dd>{location.host}</dd></div>
          <div class="r">
            <dt><span class="dot"></span>Web</dt>
            <dd>{server.web.port}<small>HTTPS with TLS 1.3</small></dd>
          </div>
          <div class="r">
            <dt><span class="dot" class:off={!server.sftp.on}></span>SSH</dt>
            <dd>{server.sftp.on ? server.sftp.port : 'Off'}<small>{server.sftp.on ? 'SFTP, keys only' : 'SFTP is not turned on'}</small></dd>
          </div>
          <div class="r">
            <dt><span class="dot" class:off={!server.webdav.on}></span>WebDAV</dt>
            <dd>{server.webdav.on ? server.webdav.path : 'Off'}<small>{server.webdav.on ? 'User name and app token' : 'WebDAV is not turned on'}</small></dd>
          </div>
          <div class="r stack">
            <dt>Certificate</dt>
            <dd>
              {#each halves(server.certificate.fingerprint) as half (half)}<span>{half}</span>{/each}
              <small>
                {server.certificate.selfSigned
                  ? 'Self-signed. Check that it matches the fingerprint the server printed when it started'
                  : 'Provided by the administrator'}
              </small>
            </dd>
          </div>
        </dl>
      </div>
    {/if}
  </div>
</div>
