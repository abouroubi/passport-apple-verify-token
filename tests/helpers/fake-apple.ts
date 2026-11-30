import { createSign, generateKeyPairSync, type KeyObject } from 'node:crypto';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';

export const APPLE_KEYS_URL = 'https://appleid.apple.com/auth/keys';
export const APPLE_ISSUER = 'https://appleid.apple.com';
export const CLIENT_ID = 'com.example.app';
export const OTHER_CLIENT_ID = 'com.someone-else.app';
export const APPLE_USER_ID = '001234.0123456789abcdef0123456789abcdef.1234';

interface SigningKey {
  kid: string;
  privateKey: KeyObject;
  publicKey: KeyObject;
}

function generateSigningKey(kid: string): SigningKey {
  return { kid, ...generateKeyPairSync('rsa', { modulusLength: 2048 }) };
}

/** Apple's current signing key, published from the start. */
const currentKey = generateSigningKey('fake-apple-key-1');
/** A key Apple rotates in later, published only after `publishNextKey()`. */
const nextKey = generateSigningKey('fake-apple-key-2');
/** A key that is never published, standing in for a forger's. */
const unpublishedKey = generateSigningKey('fake-apple-key-1');

const signingKeys = { current: currentKey, next: nextKey, unpublished: unpublishedKey };
export type SigningKeyName = keyof typeof signingKeys;

let publishedKeys: SigningKey[] = [currentKey];
let keyRequestCount = 0;

/** Makes the fake key endpoint publish the key Apple rotates in. */
export function publishNextKey(): void {
  publishedKeys = [currentKey, nextKey];
}

/** How many times the fake key endpoint has been called. */
export function appleKeyRequests(): number {
  return keyRequestCount;
}

export function resetFakeApple(): void {
  publishedKeys = [currentKey];
  keyRequestCount = 0;
}

const base64url = (value: string | Buffer) => Buffer.from(value).toString('base64url');
export const nowInSeconds = () => Math.floor(Date.now() / 1000);

export type IdTokenClaims = Record<string, unknown>;

export function idTokenClaims(overrides: IdTokenClaims = {}): IdTokenClaims {
  return {
    iss: APPLE_ISSUER,
    aud: CLIENT_ID,
    sub: APPLE_USER_ID,
    email: 'ada@privaterelay.appleid.com',
    email_verified: true,
    is_private_email: true,
    auth_time: nowInSeconds(),
    nonce_supported: true,
    iat: nowInSeconds(),
    exp: nowInSeconds() + 600,
    ...overrides,
  };
}

/**
 * Signs an id token the way Apple does (RS256), by default with the key the fake endpoint
 * publishes. `rawPayload` replaces the JSON claims with arbitrary text.
 */
export function signIdToken(
  overrides: IdTokenClaims = {},
  {
    key = 'current',
    header: headerOverrides = {},
    rawPayload,
  }: { key?: SigningKeyName; header?: Record<string, unknown>; rawPayload?: string } = {},
): string {
  const signingKey = signingKeys[key];
  const header = base64url(JSON.stringify({ alg: 'RS256', kid: signingKey.kid, ...headerOverrides }));
  const payload = base64url(rawPayload ?? JSON.stringify(idTokenClaims(overrides)));
  const signer = createSign('RSA-SHA256');
  signer.update(`${header}.${payload}`);
  return `${header}.${payload}.${base64url(signer.sign(signingKey.privateKey))}`;
}

const toJwk = ({ kid, publicKey }: SigningKey) => ({
  ...publicKey.export({ format: 'jwk' }),
  kid,
  use: 'sig',
  alg: 'RS256',
});

export const appleServer = setupServer(
  http.get(APPLE_KEYS_URL, () => {
    keyRequestCount += 1;
    return HttpResponse.json({ keys: publishedKeys.map(toJwk) });
  }),
);

export { http, HttpResponse };
