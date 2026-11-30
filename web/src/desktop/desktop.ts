import { invoke } from '@tauri-apps/api/core';

export interface Server {
  id: string;
  name: string;
  origin: string;
  /** SHA-256 of the certificate chosen for this server, when it has one of its own. */
  pin: string | null;
}

export interface Probe {
  origin: string;
  name: string;
  /** SHA-256 of the certificate the server presented, in lower-case hex. */
  fingerprint: string;
  /** Whether this computer already trusts that certificate. */
  trusted: boolean;
}

export interface LocalStatus {
  /** Whether this build can run a server of its own. */
  available: boolean;
  running: boolean;
  /** Whether a start is in progress. */
  starting: boolean;
  /** Whether the server already has its first administrator. */
  initialized: boolean;
  address: string;
}

export const desktop = {
  list: () => invoke<Server[]>('list_servers'),
  probe: (address: string) => invoke<Probe>('probe_server', { address }),
  add: (address: string, name: string, fingerprint: string | null) => invoke<Server>('add_server', { address, name, fingerprint }),
  remove: (id: string) => invoke<void>('remove_server', { id }),
  connect: (id: string) => invoke<void>('connect', { id }),
  pinningSupported: () => invoke<boolean>('pinning_supported'),
  localStatus: () => invoke<LocalStatus>('local_status'),
  startLocal: (name: string | null, password: string | null) => invoke<Server>('start_local_server', { name, password }),
  stopLocal: () => invoke<void>('stop_local_server'),
};

/** The program answers with plain sentences; anything else is not worth showing. */
export function problem(e: unknown): string {
  return typeof e === 'string' && e ? e : 'Something went wrong. Try again';
}

/** The form a server shows its certificate in: pairs of capitals with colons. */
export function colons(hex: string): string[] {
  const pairs = hex.toUpperCase().match(/../g) ?? [];
  const mid = Math.ceil(pairs.length / 2);
  return [pairs.slice(0, mid).join(':'), pairs.slice(mid).join(':')];
}

export const hostOf = (origin: string): string => origin.replace(/^https:\/\//, '');
