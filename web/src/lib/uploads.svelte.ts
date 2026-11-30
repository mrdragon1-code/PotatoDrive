// Uploads that survive a bad connection. A file is announced to the server
// with its size, then sent in pieces; each piece names the offset it continues
// from. After a failure the client asks the server how much it holds and
// carries on from there.

import { api, ApiError } from './api';
import { errorOf, xhrSend } from './xhr';
import { dirName, joinPath } from './format';

export type UploadState = 'queued' | 'uploading' | 'done' | 'failed' | 'cancelled';

export interface UploadItem {
  id: number;
  share: string;
  /** Path inside the share, including the file name. */
  path: string;
  name: string;
  size: number;
  sent: number;
  state: UploadState;
  error: string;
  /** Waiting to try again after a failure. */
  retrying: boolean;
}

const PIECE = 8 * 1024 * 1024;
const PARALLEL = 2;
const TRIES = 6;

export const uploads = $state<{ items: UploadItem[] }>({ items: [] });

const files = new Map<number, File>();
const overwrites = new Map<number, boolean>();
const controllers = new Map<number, AbortController>();
const serverIds = new Map<number, string>();
const listeners = new Set<(share: string, dir: string) => void>();
let next = 1;

/** Calls fn when a file has arrived in a folder, so a listing can refresh. Returns how to stop. */
export function onUploaded(fn: (share: string, dir: string) => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

/** Queues files for a folder of a share. */
export function enqueue(share: string, dir: string, list: File[], overwrite: boolean): void {
  for (const file of list) {
    const id = next++;
    files.set(id, file);
    overwrites.set(id, overwrite);
    uploads.items.push({
      id, share, path: joinPath(dir, file.name), name: file.name, size: file.size,
      sent: 0, state: 'queued', error: '', retrying: false,
    });
  }
  pump();
}

export function cancel(id: number): void {
  const item = uploads.items.find((i) => i.id === id);
  if (!item) return;
  if (item.state === 'queued') finish(item, 'cancelled');
  else controllers.get(id)?.abort();
}

/** Removes finished, failed and cancelled entries from the list. */
export function clearFinished(): void {
  uploads.items = uploads.items.filter((i) => i.state === 'queued' || i.state === 'uploading');
}

/**
 * Stops everything and forgets it all: what the next person at this screen
 * must not inherit. Each upload under way is cancelled on the server too, and
 * this waits for that, so call it while the session is still valid. It is best
 * effort: what the server cannot cancel (a piece still arriving, or a session
 * that has already ended) is swept by the server after a day.
 */
export async function cancelAll(): Promise<void> {
  const held = [...serverIds.values()];
  for (const ctl of controllers.values()) ctl.abort();
  uploads.items = [];
  files.clear();
  overwrites.clear();
  await Promise.allSettled(held.map((id) => api.cancelUpload(id)));
}

function finish(item: UploadItem, state: UploadState, error = ''): void {
  item.state = state;
  item.error = error;
  item.retrying = false;
  files.delete(item.id);
  overwrites.delete(item.id);
  controllers.delete(item.id);
  serverIds.delete(item.id);
}

function pump(): void {
  let running = uploads.items.filter((i) => i.state === 'uploading').length;
  for (const item of uploads.items) {
    if (running >= PARALLEL) return;
    if (item.state !== 'queued') continue;
    item.state = 'uploading';
    running++;
    void run(item);
  }
}

const sleep = (ms: number, signal: AbortSignal) =>
  new Promise<void>((resolve) => {
    const t = setTimeout(resolve, ms);
    signal.addEventListener('abort', () => (clearTimeout(t), resolve()), { once: true });
  });

/** Whether another try could help: a dropped connection, a busy or failing server, or a piece still arriving. */
const retriable = (e: unknown): boolean =>
  e instanceof ApiError &&
  (e.status === 0 || e.status >= 500 || e.status === 429 || e.code === 'upload_busy' || e.code === 'upload_interrupted');

async function run(item: UploadItem): Promise<void> {
  const file = files.get(item.id);
  if (!file) return;
  const ctl = new AbortController();
  controllers.set(item.id, ctl);
  try {
    const { id } = await api.startUpload(item.share, item.path, file.size, overwrites.get(item.id) ?? false);
    serverIds.set(item.id, id);
    let offset = 0;
    let tries = 0;
    let stalls = 0;
    for (;;) {
      try {
        const before = offset;
        offset = await sendPiece(item, file, id, offset, ctl.signal);
        tries = 0;
        if (offset >= file.size) break;
        // A server that keeps answering with the offset it already holds is
        // not taking the file; give up instead of asking for ever.
        if (offset <= before && ++stalls > TRIES) throw new Error('The server keeps refusing this upload. Try again later');
        if (offset > before) stalls = 0;
      } catch (e) {
        if (ctl.signal.aborted || !retriable(e) || ++tries > TRIES) throw e;
        item.retrying = true;
        await sleep(Math.min(1000 * 2 ** (tries - 1), 15000), ctl.signal);
        if (ctl.signal.aborted) throw new DOMException('Aborted', 'AbortError');
        try {
          offset = (await api.uploadStatus(id)).offset;
        } catch (e2) {
          if (!retriable(e2)) throw e2;
        }
        item.sent = offset;
      }
    }
    finish(item, 'done');
    for (const fn of listeners) fn(item.share, dirName(item.path));
  } catch (e) {
    const id = serverIds.get(item.id);
    // A cancelled or failed upload leaves no half-written file on the server.
    if (id) void api.cancelUpload(id).catch(() => {});
    if (e instanceof DOMException && e.name === 'AbortError') {
      finish(item, 'cancelled');
    } else {
      finish(item, 'failed', e instanceof Error ? e.message : 'The upload failed');
    }
  } finally {
    pump();
  }
}

/** Sends one piece from offset and returns the offset the server holds afterwards. */
async function sendPiece(item: UploadItem, file: File, id: string, offset: number, signal: AbortSignal): Promise<number> {
  const piece = file.slice(offset, Math.min(offset + PIECE, file.size));
  const res = await xhrSend({
    method: 'PATCH',
    url: api.uploadUrl(id),
    headers: { 'Upload-Offset': String(offset), 'Content-Type': 'application/octet-stream' },
    body: piece,
    signal,
    onProgress: (loaded) => {
      item.sent = offset + loaded;
      item.retrying = false;
    },
  });
  if (res.status === 204) return offset + piece.size;
  if (res.status === 201) return file.size;
  const err = errorOf(res);
  // The server says how much it holds when a piece failed half way or the
  // offset was wrong; carry on from there, if what it says makes sense.
  const held = Number(res.header('Upload-Offset'));
  if (
    res.header('Upload-Offset') !== null &&
    (err.code === 'offset_mismatch' || err.code === 'upload_interrupted') &&
    Number.isInteger(held) &&
    held >= 0 &&
    held <= file.size
  ) {
    item.sent = held;
    return held;
  }
  throw err;
}
