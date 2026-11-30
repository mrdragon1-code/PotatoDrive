import { ApiError, signedOut } from './api';

export interface XhrResult {
  status: number;
  header: (name: string) => string | null;
  text: string;
}

export interface XhrOptions {
  method: string;
  url: string;
  headers?: Record<string, string>;
  body?: Blob;
  /** Bytes of the body sent so far. */
  onProgress?: (loaded: number) => void;
  signal?: AbortSignal;
}

/** A transfer that moves no byte for this long is taken to be stuck. */
const STALL_MS = 60_000;

/** fetch has no upload progress, so transfers use XMLHttpRequest. */
export function xhrSend(o: XhrOptions): Promise<XhrResult> {
  return new Promise((resolve, reject) => {
    if (o.signal?.aborted) {
      reject(new DOMException('Aborted', 'AbortError'));
      return;
    }
    const x = new XMLHttpRequest();
    x.open(o.method, o.url);
    x.withCredentials = true;
    for (const [k, v] of Object.entries(o.headers ?? {})) x.setRequestHeader(k, v);

    // Time is counted from the last sign of life, not from the start: a big
    // piece on a slow line is fine, a silent one is not.
    let stalled = false;
    let watchdog: ReturnType<typeof setTimeout> | undefined;
    const kick = () => {
      clearTimeout(watchdog);
      watchdog = setTimeout(() => {
        stalled = true;
        x.abort();
      }, STALL_MS);
    };
    kick();
    x.upload.onprogress = (e) => {
      kick();
      o.onProgress?.(e.loaded);
    };
    x.onload = () => resolve({ status: x.status, header: (n) => x.getResponseHeader(n), text: x.responseText });
    x.onerror = () => reject(new ApiError(0, 'network', 'Cannot reach the server. Check the connection and try again'));
    x.onabort = () =>
      reject(stalled ? new ApiError(0, 'network', 'The connection stopped moving data. Check it and try again') : new DOMException('Aborted', 'AbortError'));
    const onAbort = () => x.abort();
    o.signal?.addEventListener('abort', onAbort, { once: true });
    x.onloadend = () => {
      clearTimeout(watchdog);
      o.signal?.removeEventListener('abort', onAbort);
    };
    x.send(o.body ?? null);
  });
}

/** Turns an error answer from xhrSend into an ApiError. */
export function errorOf(r: XhrResult): ApiError {
  let code = 'error';
  let message = 'Something went wrong. Try again';
  try {
    const b = JSON.parse(r.text) as { error?: string; message?: string };
    code = b.error ?? code;
    message = b.message ?? message;
  } catch {
    // keep the generic message
  }
  if (r.status === 401 && code === 'unauthenticated') signedOut();
  return new ApiError(r.status, code, message, Number(r.header('Retry-After')) || 0);
}
