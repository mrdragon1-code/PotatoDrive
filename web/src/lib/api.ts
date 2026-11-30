// The JSON API of the server, typed. Every call goes through request(), which
// turns an error answer into an ApiError that carries the server's own message
// (written to be shown as is).

export type Level = 'read' | 'write' | 'admin';

export interface User {
  id: number;
  name: string;
  admin: boolean;
}

export interface ServerInfo {
  name: string;
  web: { on: boolean; port: string };
  sftp: { on: boolean; port: string };
  webdav: { on: boolean; path: string };
  passkeys: boolean;
  certificate: { fingerprint: string; selfSigned: boolean };
}

export interface ShareAccess {
  id: number;
  name: string;
  level: Level;
}

export interface Entry {
  name: string;
  dir: boolean;
  size: number;
  modified: string;
}

export interface Listing {
  level: Level;
  entries: Entry[];
}

export interface OverviewShare {
  id: number;
  name: string;
  level: Level | '';
  bytes: number;
  files: number;
  measured: boolean;
}

export interface Activity {
  at: string;
  actor: string;
  action: string;
  target: string;
  outcome: string;
  ip?: string;
}

export interface Overview {
  shares: OverviewShare[];
  usedBytes: number;
  capacityBytes: number;
  freeBytes: number;
  usedDeltaWeek?: number;
  sharesNewMonth: number;
  signedIn?: number;
  activity: Activity[];
}

export interface Credential {
  id: number;
  name: string;
  fingerprint?: string;
  token?: string;
  createdAt: string;
  lastUsedAt: string | null;
}

export interface Passkey {
  id: number;
  name: string;
  createdAt: string;
  lastUsedAt: string | null;
  synced: boolean;
}

export interface ShareLink {
  id: number;
  token?: string;
  path: string;
  kind: 'download' | 'upload';
  hasPassword: boolean;
  expiresAt: string | null;
  maxDownloads: number;
  downloads: number;
  maxUploadBytes: number;
  maxUploadFiles: number;
  uploadedBytes: number;
  uploadedFiles: number;
  revoked: boolean;
  createdBy: string;
  createdAt: string;
}

export interface NewLink {
  path: string;
  kind: 'download' | 'upload';
  password?: string;
  expiresInHours?: number;
  maxDownloads?: number;
  maxUploadMiB?: number;
  maxUploadFiles?: number;
}

export interface PublicInfo {
  kind: 'download' | 'upload';
  passwordRequired: boolean;
  unlocked: boolean;
  expiresAt?: string;
  name?: string;
  dir?: boolean;
}

export interface AdminUser {
  id: number;
  name: string;
  admin: boolean;
  disabled: boolean;
  createdAt: string;
}

export interface Group {
  id: number;
  name: string;
  members: string[];
}

export interface AdminShare {
  id: number;
  name: string;
  path: string;
  createdAt: string;
}

export interface Rule {
  userId?: number;
  groupId?: number;
  name: string;
  level: Level;
  deny: boolean;
}

export interface AuditEvent {
  id: number;
  at: string;
  actor: string;
  ip: string;
  action: string;
  target: string;
  outcome: string;
  detail: string;
}

export interface Ceremony {
  ceremony: string;
  options: unknown;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  /** Seconds the server asks to wait, 0 if it did not say. */
  readonly retryAfter: number;

  constructor(status: number, code: string, message: string, retryAfter = 0) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.retryAfter = retryAfter;
  }
}

let onSignedOut: () => void = () => {};

/** Sets what happens when the server says the session has ended. */
export function setSignedOutHandler(fn: () => void): void {
  onSignedOut = fn;
}

/** Reports that the server said the session has ended, for answers that do not come through request(). */
export function signedOut(): void {
  onSignedOut();
}

interface Opts {
  signal?: AbortSignal;
  /** Do not treat "not signed in" as a signed-out session (login and me). */
  quiet401?: boolean;
}

async function request<T>(method: string, url: string, body?: unknown, opts: Opts = {}): Promise<T> {
  const init: RequestInit = { method, credentials: 'same-origin', signal: opts.signal };
  if (body !== undefined) {
    init.headers = { 'Content-Type': 'application/json' };
    init.body = JSON.stringify(body);
  }
  let res: Response;
  try {
    res = await fetch(url, init);
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') throw e;
    throw new ApiError(0, 'network', 'Cannot reach the server. Check the connection and try again');
  }
  if (res.ok) {
    // Some successful answers have no body (201 for a new folder, 204).
    const text = await res.text();
    return (text === '' ? undefined : JSON.parse(text)) as T;
  }
  let code = 'error';
  let message = 'Something went wrong. Try again';
  try {
    const b = (await res.json()) as { error?: string; message?: string };
    code = b.error ?? code;
    message = b.message ?? message;
  } catch {
    // not JSON: keep the generic message
  }
  if (res.status === 401 && code === 'unauthenticated' && !opts.quiet401) onSignedOut();
  throw new ApiError(res.status, code, message, Number(res.headers.get('Retry-After')) || 0);
}

/** Encodes a path inside a share for use in a URL, keeping its slashes. */
export function encodePath(p: string): string {
  return p === '' || p === '.' ? '' : p.split('/').map(encodeURIComponent).join('/');
}

const get = <T>(url: string, signal?: AbortSignal) => request<T>('GET', url, undefined, { signal });
const post = <T = void>(url: string, body: unknown = {}) => request<T>('POST', url, body);
const del = <T = void>(url: string, body?: unknown) => request<T>('DELETE', url, body);

export const api = {
  server: () => get<ServerInfo>('/api/server'),
  login: (name: string, password: string, code = '') =>
    request<{ user: User }>('POST', '/api/login', { name, password, code }, { quiet401: true }),
  logout: () => post('/api/logout'),
  me: () => request<{ user: User }>('GET', '/api/me', undefined, { quiet401: true }),
  overview: (signal?: AbortSignal) => get<Overview>('/api/overview', signal),

  shares: () => get<{ shares: ShareAccess[] }>('/api/shares').then((r) => r.shares),
  list: (share: string, path: string, signal?: AbortSignal) =>
    get<Listing>(`/api/shares/${encodeURIComponent(share)}/list/${encodePath(path)}`, signal),
  mkdir: (share: string, path: string) => post(`/api/shares/${encodeURIComponent(share)}/mkdir`, { path }),
  move: (share: string, from: string, to: string) =>
    post(`/api/shares/${encodeURIComponent(share)}/move`, { from, to }),
  remove: (share: string, path: string, recursive: boolean) =>
    del(`/api/shares/${encodeURIComponent(share)}/files/${encodePath(path)}${recursive ? '?recursive=1' : ''}`),
  downloadUrl: (share: string, path: string) =>
    `/api/shares/${encodeURIComponent(share)}/download/${encodePath(path)}`,
  startUpload: (share: string, path: string, size: number, overwrite: boolean) =>
    post<{ id: string }>(`/api/shares/${encodeURIComponent(share)}/uploads`, { path, size, overwrite }),
  uploadStatus: (id: string) => get<{ offset: number }>(`/api/uploads/${encodeURIComponent(id)}`),
  cancelUpload: (id: string) => del(`/api/uploads/${encodeURIComponent(id)}`),
  uploadUrl: (id: string) => `/api/uploads/${encodeURIComponent(id)}`,

  links: (share: string) =>
    get<{ links: ShareLink[] }>(`/api/shares/${encodeURIComponent(share)}/links`).then((r) => r.links),
  createLink: (share: string, link: NewLink) =>
    post<ShareLink>(`/api/shares/${encodeURIComponent(share)}/links`, link),
  revokeLink: (share: string, id: number) =>
    post(`/api/shares/${encodeURIComponent(share)}/links/${id}/revoke`),

  changePassword: (current: string, next: string) => post('/api/me/password', { current, new: next }),
  totpStatus: () => get<{ enabled: boolean; recoveryCodesLeft: number }>('/api/me/totp'),
  totpBegin: () => post<{ secret: string; uri: string }>('/api/me/totp/begin'),
  totpConfirm: (code: string) => post<{ recoveryCodes: string[] }>('/api/me/totp/confirm', { code }),
  totpDisable: (password: string) => post('/api/me/totp/disable', { password }),

  passkeys: () => get<{ passkeys: Passkey[] }>('/api/me/passkeys').then((r) => r.passkeys),
  passkeyBegin: (password: string) => post<Ceremony>('/api/me/passkeys/begin', { password }),
  passkeyFinish: (ceremony: string, name: string, response: unknown) =>
    post<Passkey>('/api/me/passkeys/finish', { ceremony, name, response }),
  passkeyDelete: (id: number, password: string) => post(`/api/me/passkeys/${id}/delete`, { password }),
  passkeyLoginBegin: () => post<Ceremony>('/api/passkeys/login/begin'),
  passkeyLoginFinish: (ceremony: string, response: unknown) =>
    request<{ user: User }>('POST', '/api/passkeys/login/finish', { ceremony, response }, { quiet401: true }),

  sshKeys: () => get<{ keys: Credential[] }>('/api/me/sshkeys').then((r) => r.keys),
  addSSHKey: (name: string, key: string, password: string) =>
    post<Credential>('/api/me/sshkeys', { name, key, password }),
  deleteSSHKey: (id: number) => post(`/api/me/sshkeys/${id}/delete`),
  appTokens: () => get<{ tokens: Credential[] }>('/api/me/apptokens').then((r) => r.tokens),
  createAppToken: (name: string, password: string) => post<Credential>('/api/me/apptokens', { name, password }),
  deleteAppToken: (id: number) => post(`/api/me/apptokens/${id}/delete`),

  admin: {
    users: () => get<{ users: AdminUser[] }>('/api/admin/users').then((r) => r.users),
    createUser: (name: string, password: string, admin: boolean) =>
      post<AdminUser>('/api/admin/users', { name, password, admin }),
    setDisabled: (id: number, disabled: boolean) => post(`/api/admin/users/${id}/${disabled ? 'disable' : 'enable'}`),
    setPassword: (id: number, password: string) => post(`/api/admin/users/${id}/password`, { password }),
    deleteUser: (id: number) => del(`/api/admin/users/${id}`),
    groups: () => get<{ groups: Group[] }>('/api/admin/groups').then((r) => r.groups),
    createGroup: (name: string) => post<Group>('/api/admin/groups', { name }),
    deleteGroup: (id: number) => del(`/api/admin/groups/${id}`),
    addMember: (id: number, user: string) => post(`/api/admin/groups/${id}/members`, { user }),
    removeMember: (id: number, userId: number) => del(`/api/admin/groups/${id}/members/${userId}`),
    shares: () => get<{ shares: AdminShare[]; roots: string[] | null }>('/api/admin/shares'),
    createShare: (name: string, path: string) => post<AdminShare>('/api/admin/shares', { name, path }),
    deleteShare: (id: number) => del(`/api/admin/shares/${id}`),
    rules: (id: number) => get<{ rules: Rule[] }>(`/api/admin/shares/${id}/acl`).then((r) => r.rules),
    setRule: (id: number, rule: { userId?: number; groupId?: number; level: Level; deny: boolean }) =>
      post(`/api/admin/shares/${id}/acl`, { userId: 0, groupId: 0, ...rule }),
    removeRule: (id: number, who: { userId?: number; groupId?: number }) =>
      post(`/api/admin/shares/${id}/acl/remove`, { userId: 0, groupId: 0, level: '', deny: false, ...who }),
    audit: (before = 0, limit = 100) =>
      get<{ events: AuditEvent[] }>(`/api/admin/audit?limit=${limit}${before ? `&before=${before}` : ''}`).then(
        (r) => r.events,
      ),
  },

  pub: {
    info: (token: string) => get<PublicInfo>(`/api/public/${encodeURIComponent(token)}`),
    unlock: (token: string, password: string) => post(`/api/public/${encodeURIComponent(token)}/unlock`, { password }),
    list: (token: string, path: string) =>
      get<{ entries: Entry[] }>(`/api/public/${encodeURIComponent(token)}/list/${encodePath(path)}`).then(
        (r) => r.entries,
      ),
    downloadUrl: (token: string, path: string) =>
      `/api/public/${encodeURIComponent(token)}/download/${encodePath(path)}`,
    uploadUrl: (token: string, name: string) =>
      `/api/public/${encodeURIComponent(token)}/files/${encodeURIComponent(name)}`,
  },
};
