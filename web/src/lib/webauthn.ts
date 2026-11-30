// Passkeys without relying on newer browser helpers: the server speaks the
// standard JSON form (base64url for binary values), and these functions
// convert to and from what navigator.credentials wants.

const toBuffer = (s: string): ArrayBuffer => {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
};

const toBase64Url = (buf: ArrayBuffer | null | undefined): string | undefined => {
  if (!buf) return undefined;
  let bin = '';
  for (const b of new Uint8Array(buf)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};

interface DescriptorJSON {
  type: PublicKeyCredentialType;
  id: string;
  transports?: AuthenticatorTransport[];
}

const descriptors = (list?: DescriptorJSON[]): PublicKeyCredentialDescriptor[] | undefined =>
  list?.map((d) => ({ ...d, id: toBuffer(d.id) }));

/** Whether this browser can do passkeys at all. */
export const passkeysSupported = (): boolean =>
  typeof window.PublicKeyCredential !== 'undefined' && !!navigator.credentials;

/** Why a passkey step ended, in words for a person. */
export function passkeyProblem(e: unknown): string {
  if (e instanceof DOMException) {
    if (e.name === 'NotAllowedError') return 'The passkey request was cancelled or took too long';
    if (e.name === 'InvalidStateError') return 'This device already has a passkey for this account';
    if (e.name === 'SecurityError') return 'Passkeys need this site to be opened by its domain name';
  }
  return 'The passkey could not be used. Try again or use your password';
}

/** Asks the browser to create a passkey from the server's options. */
export async function createPasskey(options: unknown): Promise<unknown> {
  const pk = (options as { publicKey: Record<string, unknown> }).publicKey;
  const user = pk.user as { id: string; name: string; displayName: string };
  const publicKey = {
    ...pk,
    challenge: toBuffer(pk.challenge as string),
    user: { ...user, id: toBuffer(user.id) },
    excludeCredentials: descriptors(pk.excludeCredentials as DescriptorJSON[] | undefined),
  } as unknown as PublicKeyCredentialCreationOptions;
  const cred = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
  if (!cred) throw new DOMException('No credential', 'NotAllowedError');
  const r = cred.response as AuthenticatorAttestationResponse;
  return {
    id: cred.id,
    rawId: toBase64Url(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    response: {
      clientDataJSON: toBase64Url(r.clientDataJSON),
      attestationObject: toBase64Url(r.attestationObject),
      transports: typeof r.getTransports === 'function' ? r.getTransports() : [],
    },
    clientExtensionResults: cred.getClientExtensionResults(),
  };
}

/** Asks the browser to sign in with a passkey from the server's options. */
export async function getPasskey(options: unknown): Promise<unknown> {
  const pk = (options as { publicKey: Record<string, unknown> }).publicKey;
  const publicKey = {
    ...pk,
    challenge: toBuffer(pk.challenge as string),
    allowCredentials: descriptors(pk.allowCredentials as DescriptorJSON[] | undefined),
  } as unknown as PublicKeyCredentialRequestOptions;
  const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
  if (!cred) throw new DOMException('No credential', 'NotAllowedError');
  const r = cred.response as AuthenticatorAssertionResponse;
  return {
    id: cred.id,
    rawId: toBase64Url(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    response: {
      clientDataJSON: toBase64Url(r.clientDataJSON),
      authenticatorData: toBase64Url(r.authenticatorData),
      signature: toBase64Url(r.signature),
      userHandle: toBase64Url(r.userHandle),
    },
    clientExtensionResults: cred.getClientExtensionResults(),
  };
}
