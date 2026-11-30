import type { Activity } from './api';
import { baseName, relativeTime } from './format';

// [past tense, "could not" form]. What follows is the object, if any.
const verbs: Record<string, [string, string]> = {
  'login.password': ['signed in', 'sign in'],
  'login.passkey': ['signed in with a passkey', 'sign in with a passkey'],
  logout: ['signed out', 'sign out'],
  'password.change': ['changed their password', 'change their password'],
  'totp.enable': ['turned on the authenticator app', 'turn on the authenticator app'],
  'totp.disable': ['turned off the authenticator app', 'turn off the authenticator app'],
  'passkey.add': ['added a passkey', 'add a passkey'],
  'passkey.delete': ['removed a passkey', 'remove a passkey'],
  'sshkey.add': ['added an SSH key', 'add an SSH key'],
  'sshkey.delete': ['removed an SSH key', 'remove an SSH key'],
  'apptoken.create': ['created an app token', 'create an app token'],
  'apptoken.delete': ['removed an app token', 'remove an app token'],
  'file.upload': ['uploaded', 'upload'],
  'file.download': ['downloaded', 'download'],
  'file.mkdir': ['created the folder', 'create the folder'],
  'file.move': ['moved', 'move'],
  'file.delete': ['deleted', 'delete'],
  // The same things done over SFTP or WebDAV; details() names the channel.
  'sftp.read': ['downloaded', 'download'],
  'sftp.write': ['uploaded', 'upload'],
  'sftp.truncate': ['changed', 'change'],
  'sftp.rename': ['moved', 'move'],
  'sftp.mkdir': ['created the folder', 'create the folder'],
  'sftp.delete': ['deleted', 'delete'],
  'dav.write': ['uploaded', 'upload'],
  'dav.move': ['moved', 'move'],
  'dav.mkdir': ['created the folder', 'create the folder'],
  'dav.delete': ['deleted', 'delete'],
  'admin.access': ['opened the administration', 'open the administration'],
  'link.create': ['created a link to', 'create a link to'],
  'link.revoke': ['turned off a link to', 'turn off a link to'],
  'admin.share.create': ['published the share', 'publish the share'],
  'admin.share.delete': ['removed the share', 'remove the share'],
  'admin.acl.set': ['changed who can open', 'change who can open'],
  'admin.acl.remove': ['changed who can open', 'change who can open'],
  'admin.user.create': ['added the user', 'add the user'],
  'admin.user.disable': ['turned off the user', 'turn off the user'],
  'admin.user.enable': ['turned on the user', 'turn on the user'],
  'admin.user.password': ['set a new password for', 'set a new password for'],
  'admin.user.delete': ['removed the user', 'remove the user'],
  'admin.group.create': ['added the group', 'add the group'],
  'admin.group.delete': ['removed the group', 'remove the group'],
};

// Events done by whoever holds a link, not by a signed-in person: [done, refused].
const byLink: Record<string, [(o: string) => string, (o: string) => string]> = {
  'link.unlock': [(o) => `A link to ${o} was unlocked`, (o) => `A wrong password was entered for a link to ${o}`],
  'link.download': [(o) => `A link to ${o} was used to download`, (o) => `A download through a link to ${o} was refused`],
  'link.upload': [(o) => `A file was uploaded through a link to ${o}`, (o) => `An upload through a link to ${o} was refused`],
};

const FILE_EVENT = /^(file|link|sftp|dav)\./;

/** The share part of "share:path" targets, "" for events that have none. */
export function shareOf(a: Activity): string {
  if (!FILE_EVENT.test(a.action)) return '';
  const i = a.target.indexOf(':');
  return i < 0 ? a.target : a.target.slice(0, i);
}

/**
 * What an event is about: the file or folder, the share if it is the top
 * folder, or the name the event carries. Access rules name their share by
 * id, so names maps ids to shares to show it.
 */
function objectOf(a: Activity, names: ReadonlyMap<number, string>): string {
  const colon = a.target.indexOf(':');
  if (FILE_EVENT.test(a.action)) {
    if (colon < 0) return a.target;
    const path = a.target.slice(colon + 1);
    return path === '.' || path === '' ? a.target.slice(0, colon) : baseName(path);
  }
  if (a.action === 'admin.access') return ''; // the target is an address of the interface
  if (a.action.startsWith('admin.acl')) {
    // The web names the share by id ("#3:user#7"), the command line by name ("docs:marta").
    const head = a.target.slice(0, colon < 0 ? undefined : colon);
    if (!head.startsWith('#')) return head;
    return names.get(Number(head.slice(1))) ?? 'a share';
  }
  return a.target.startsWith('#') ? '' : a.target;
}

/** The small print under an event: what went wrong, where, how, from where and when. */
export function details(a: Activity, now = Date.now()): string {
  const refused = a.outcome === 'ok' ? '' : a.outcome === 'denied' ? 'Refused' : 'Failed';
  const channel = a.action.startsWith('sftp.') ? 'SFTP' : a.action.startsWith('dav.') ? 'WebDAV' : '';
  return [refused, shareOf(a), channel, a.ip ? `from ${a.ip}` : '', relativeTime(a.at, now)].filter(Boolean).join(' · ');
}

/** One line of the audit log as a sentence, and whether it was a refusal or a failure. */
export function sentence(a: Activity, names: ReadonlyMap<number, string> = new Map()): { text: string; bad: boolean } {
  const bad = a.outcome !== 'ok';
  const obj = objectOf(a, names);
  const link = byLink[a.action];
  if (link) return { text: link[bad ? 1 : 0](obj), bad };
  const v = verbs[a.action];
  const tail = obj ? ` ${obj}` : '';
  if (!v) return { text: `${a.actor}: ${a.action}${tail}`, bad };
  return { text: bad ? `${a.actor} could not ${v[1]}${tail}` : `${a.actor} ${v[0]}${tail}`, bad };
}
