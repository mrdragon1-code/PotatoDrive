<script lang="ts">
  import { icons, type IconName } from '../lib/icons';

  let { name, small = false }: { name: IconName; small?: boolean } = $props();
</script>

<svg class="icon" class:s={small} viewBox="0 0 24 24" aria-hidden="true" focusable="false">{@html icons[name]}</svg>
