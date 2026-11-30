import './app.css';
import { mount } from 'svelte';
import App from './App.svelte';
import { startRouter } from './lib/router.svelte';
import { startTheme } from './lib/theme.svelte';

startTheme();
startRouter();

const target = document.getElementById('app');
if (!target) throw new Error('The page has no #app element');
mount(App, { target });
