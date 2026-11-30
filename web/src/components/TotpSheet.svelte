<script lang="ts">
  import { onMount, tick } from 'svelte';
  import Sheet from './Sheet.svelte';
  import Icon from './Icon.svelte';
  import { api } from '../lib/api';
  import { messageOf } from '../lib/toast.svelte';
  import { copyText } from '../lib/clipboard';

  let { onclose }: { onclose: () => void } = $props();

  const id = $props.id();
  let step = $state<'scan' | 'codes'>('scan');
  let setup = $state<{ secret: string; uri: string } | null>(null);
  let qr = $state<{ size: number; d: string } | null>(null);
  let code = $state('');
  let busy = $state(false);
  let error = $state('');
  let codes = $state<string[]>([]);

  onMount(async () => {
    try {
      setup = await api.totpBegin();
      // The QR encoder is only needed here, so it loads now and not with the page.
      const { default: qrcode } = await import('qrcode-generator');
      const q = qrcode(0, 'M');
      q.addData(setup.uri);
      q.make();
      const n = q.getModuleCount();
      let d = '';
      for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (q.isDark(r, c)) d += `M${c},${r}h1v1h-1z`;
      qr = { size: n, d };
    } catch (e) {
      error = messageOf(e);
    }
  });

  const grouped = $derived(setup ? (setup.secret.match(/.{1,4}/g) ?? []).join(' ') : '');

  async function confirm(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = '';
    try {
      codes = (await api.totpConfirm(code.trim())).recoveryCodes;
      step = 'codes';
      // The Turn on button is gone with the form: start at the one that ends this step.
      await tick();
      document.getElementById(`${id}-done`)?.focus();
    } catch (err) {
      error = messageOf(err);
    } finally {
      busy = false;
    }
  }
</script>

<!-- The recovery codes are shown once, so only the button that says they were
     saved closes the sheet at that step. -->
<Sheet title={step === 'scan' ? 'Turn on the authenticator app' : 'Keep your recovery codes'} dismissible={step === 'scan'} {onclose}>
  {#if step === 'scan'}
    <form id="{id}-form" class="stack" onsubmit={confirm}>
      <p class="sub">Scan this code with an authenticator app, such as the one on your phone. It will then give you a new 6 digit code every 30 seconds.</p>
      {#if qr}
        <svg class="qr" viewBox="-2 -2 {qr.size + 4} {qr.size + 4}" role="img" aria-label="QR code for your authenticator app" shape-rendering="crispEdges">
          <path d={qr.d} fill="#000" />
        </svg>
      {:else if !error}
        <div class="qr" aria-busy="true"></div>
      {/if}
      {#if setup}
        <div class="field">
          <span class="label" id="{id}-key">Or type this key in</span>
          <div class="copybox">
            <code aria-labelledby="{id}-key">{grouped}</code>
            <button type="button" class="btn secondary" onclick={() => copyText(setup?.secret ?? '', 'Key')}><Icon name="copy" />Copy</button>
          </div>
        </div>
        <div class="field">
          <label for="{id}-code">Code from the app</label>
          <input id="{id}-code" class="input mono" inputmode="numeric" autocomplete="one-time-code" bind:value={code} required data-autofocus />
          <span class="hint">This proves the app is set up. It will be asked for every time you sign in with a password.</span>
        </div>
      {/if}
      {#if error}
        <div class="alert neg" role="alert"><Icon name="alert" small /><span>{error}</span></div>
      {/if}
    </form>
  {:else}
    <div class="stack">
      <p class="sub">If you lose your phone, each of these codes can be used once instead of the app's code. They are shown only now. Keep them somewhere safe.</p>
      <ul class="codes" aria-label="Recovery codes">
        {#each codes as c (c)}<li>{c}</li>{/each}
      </ul>
      <button type="button" class="btn secondary" onclick={() => copyText(codes.join('\n'), 'Codes')}><Icon name="copy" />Copy all codes</button>
    </div>
  {/if}

  {#snippet footer()}
    {#if step === 'scan'}
      <button type="button" class="btn secondary" onclick={onclose}>Cancel</button>
      <button type="submit" class="btn primary" form="{id}-form" disabled={busy || !setup || code.trim() === ''}>Turn on</button>
    {:else}
      <button type="button" id="{id}-done" class="btn primary" onclick={onclose}>I have saved them</button>
    {/if}
  {/snippet}
</Sheet>
