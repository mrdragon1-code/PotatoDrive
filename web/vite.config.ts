import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

// The build goes straight into the folder the Go binary embeds. The folder
// is cleaned by scripts/clean-dist.mjs, which keeps .gitkeep.
export default defineConfig({
  plugins: [svelte()],
  build: {
    outDir: '../internal/webui/dist',
    emptyOutDir: false,
    target: 'es2022',
    // The page runs under a CSP without inline scripts.
    modulePreload: { polyfill: false },
    sourcemap: false,
  },
  server: {
    proxy: {
      '/api': { target: 'https://127.0.0.1:8443', secure: false },
      '/dav': { target: 'https://127.0.0.1:8443', secure: false },
    },
  },
});
