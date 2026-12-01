import '../app.css';
import { mount } from 'svelte';
import Picker from './Picker.svelte';
import { startTheme } from '../lib/theme.svelte';

// The page that decides which servers to trust is never shown inside another
// page: a server's page could otherwise put it in a frame and invite a click.
// The app's content policy forbids framing too; this is the second lock.
if (window.top === window.self) {
  startTheme();

  const target = document.getElementById('app');
  if (!target) throw new Error('The page has no #app element');
  mount(Picker, { target });
}
