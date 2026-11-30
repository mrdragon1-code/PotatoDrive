const UNITS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];

/** Sizes the way operating systems show them: 1 KB is 1024 bytes. */
export function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return '–';
  let v = n;
  let i = 0;
  while (v >= 1024 && i < UNITS.length - 1) {
    v /= 1024;
    i++;
  }
  if (i === 0) return `${Math.round(v)} B`;
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${UNITS[i]}`;
}

/** Splits a size into its number and unit, for a big figure with a small unit. */
export function splitBytes(n: number): { value: string; unit: string } {
  const [value = '0', unit = 'B'] = formatBytes(n).split(' ');
  return { value, unit };
}

const number = new Intl.NumberFormat();
export const formatCount = (n: number): string => number.format(n);

const dateFmt = new Intl.DateTimeFormat(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
const timeFmt = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit' });
const stampFmt = new Intl.DateTimeFormat(undefined, {
  month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit',
});

/** A date for a file list: the time for today, the date otherwise. */
export function formatModified(iso: string, now = new Date()): string {
  const d = new Date(iso);
  return d.toDateString() === now.toDateString() ? timeFmt.format(d) : dateFmt.format(d);
}

export const formatDate = (iso: string): string => dateFmt.format(new Date(iso));
export const formatStamp = (iso: string): string => stampFmt.format(new Date(iso));

/** How long ago, in words, falling back to a date after two days. */
export function relativeTime(iso: string, now = Date.now()): string {
  const s = Math.round((now - Date.parse(iso)) / 1000);
  if (s < 45) return 'just now';
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 24) return h === 1 ? '1 hour ago' : `${h} hours ago`;
  if (h < 48) return 'Yesterday';
  return dateFmt.format(new Date(iso));
}

/** How long until, in words: "6 days", "3 hours". */
export function timeUntil(iso: string, now = Date.now()): string {
  const m = Math.round((Date.parse(iso) - now) / 60000);
  if (m < 1) return 'less than a minute';
  if (m < 60) return m === 1 ? '1 minute' : `${m} minutes`;
  const h = Math.round(m / 60);
  if (h < 48) return h === 1 ? '1 hour' : `${h} hours`;
  const d = Math.round(h / 24);
  return `${d} days`;
}

export function initial(name: string): string {
  return (name.trim()[0] ?? '?').toUpperCase();
}

/** The last segment of a path inside a share. */
export function baseName(p: string): string {
  const i = p.lastIndexOf('/');
  return i < 0 ? p : p.slice(i + 1);
}

/** The folder part of a path inside a share, "" for the top. */
export function dirName(p: string): string {
  const i = p.lastIndexOf('/');
  return i < 0 ? '' : p.slice(0, i);
}

export function joinPath(dir: string, name: string): string {
  return dir === '' ? name : `${dir}/${name}`;
}
