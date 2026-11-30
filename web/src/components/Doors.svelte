<script lang="ts">
  import { session } from '../lib/session.svelte';
</script>

{#if session.server}
  {@const s = session.server}
  <div class="doors" role="group" aria-label="Services">
    <div class="doors-label">Doors</div>
    <div class="doorsrow">
      <span class="dot"></span>Web<span class="port">{s.web.port}</span>
    </div>
    <div class="doorsrow">
      <span class="dot" class:off={!s.sftp.on}></span>SSH<span class="port">{s.sftp.on ? s.sftp.port : 'off'}</span>
    </div>
    <div class="doorsrow">
      <span class="dot" class:off={!s.webdav.on}></span>WebDAV<span class="port">{s.webdav.on ? s.webdav.path : 'off'}</span>
    </div>
  </div>
{/if}
