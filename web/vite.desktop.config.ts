import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

// The server picker that ships inside the desktop app. It is a page of its own,
// built next to the web interface and sharing its styles and components, and
// the desktop app bundles the result. It never talks to a server itself: the
// program does that.
export default defineConfig({
  plugins: [svelte()],
  build: {
    outDir: '../desktop/dist',
    emptyOutDir: true,
    target: 'es2022',
    modulePreload: { polyfill: false },
    sourcemap: false,
    rollupOptions: { input: 'desktop.html' },
  },
  server: { port: 5174, strictPort: true },
});
