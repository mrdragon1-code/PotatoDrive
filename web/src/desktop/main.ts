import '../app.css';
import { mount } from 'svelte';
import Picker from './Picker.svelte';
import { startTheme } from '../lib/theme.svelte';

startTheme();

const target = document.getElementById('app');
if (!target) throw new Error('The page has no #app element');
mount(Picker, { target });
