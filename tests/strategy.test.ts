import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { Strategy } from '../src/index.js';
import {
  APPLE_ISSUER,
  APPLE_USER_ID,
  CLIENT_ID,
  OTHER_CLIENT_ID,
  appleKeyRequests,
  appleServer,
  http,
  HttpResponse,
  nowInSeconds,
  publishNextKey,
  resetFakeApple,
  signIdToken,
} from './helpers/fake-apple.js';
import { runStrategy } from './helpers/run-strategy.js';

beforeAll(() => appleServer.listen({ onUnhandledFrame: 'error' }));
afterEach(() => {
  appleServer.resetHandlers();
  resetFakeApple();
  vi.useRealTimers();
});
afterAll(() => appleServer.close());

const USER = { id: '1234' };
const INFO = { scope: 'read' };

type Options = ConstructorParameters<typeof Strategy>[0];

function createStrategy(options: Exclude<Options, () => unknown> = {}) {
  const verify = vi.fn((_parsedToken: unknown, _appleId: unknown, done: (...args: unknown[]) => void) =>
    done(null, USER, INFO),
  );
  return { strategy: new Strategy({ clientId: CLIENT_ID, ...options }, verify), verify };
}

const idTokenRequest = (token = signIdToken()) => ({ headers: {}, body: { id_token: token } });

describe('Strategy', () => {
  it('is named apple-verify-token', () => {
    expect(createStrategy().strategy.name).toBe('apple-verify-token');
  });

  it('throws if constructed without a verify callback', () => {
    expect(() => new Strategy({})).toThrow('AppleVerifyTokenStrategy requires a verify function');
  });

  describe('valid id tokens', () => {
    it('passes the verified claims and Apple user id to the verify callback', async () => {
      const { strategy, verify } = createStrategy();
      const outcome = await runStrategy(strategy, idTokenRequest());
      expect(outcome).toEqual({ kind: 'success', user: USER, info: INFO });
      expect(verify).toHaveBeenCalledWith(
        expect.objectContaining({ iss: APPLE_ISSUER, aud: CLIENT_ID, sub: APPLE_USER_ID }),
        APPLE_USER_ID,
        expect.any(Function),
      );
    });

    it.each([
      { source: 'id_token in the query string', req: (token: string) => ({ headers: {}, query: { id_token: token } }) },
      { source: 'id_token in the body', req: (token: string) => ({ headers: {}, body: { id_token: token } }) },
      {
        source: 'access_token in the query string',
        req: (token: string) => ({ headers: {}, query: { access_token: token } }),
      },
      { source: 'access_token in the body', req: (token: string) => ({ headers: {}, body: { access_token: token } }) },
      {
        source: 'a Bearer authorization header',
        req: (token: string) => ({ headers: { authorization: `Bearer ${token}` } }),
      },
    ])('reads a token sent as $source', async ({ req }) => {
      const { strategy } = createStrategy();
      const outcome = await runStrategy(strategy, req(signIdToken()));
      expect(outcome).toEqual({ kind: 'success', user: USER, info: INFO });
    });

    it('accepts a token issued to any client id in the clientId array', async () => {
      const { strategy } = createStrategy({ clientId: [OTHER_CLIENT_ID, CLIENT_ID] });
      const outcome = await runStrategy(strategy, idTokenRequest());
      expect(outcome).toMatchObject({ kind: 'success' });
    });

    it('checks the issuer against `appleIssuer` when it is set', async () => {
      const issuer = 'https://appleid.example.test';
      const { strategy } = createStrategy({ appleIssuer: issuer });
      expect(await runStrategy(strategy, idTokenRequest(signIdToken({ iss: issuer })))).toMatchObject({
        kind: 'success',
      });
      expect(await runStrategy(strategy, idTokenRequest())).toMatchObject({ kind: 'fail', status: 401 });
    });

    it('fetches the keys from `appleIdKeysUrl` when it is set', async () => {
      const keysUrl = 'https://keys.example.test/apple';
      appleServer.use(http.get(keysUrl, () => HttpResponse.json({ keys: [] })));
      const { strategy } = createStrategy({ appleIdKeysUrl: keysUrl });
      const outcome = await runStrategy(strategy, idTokenRequest());
      expect(outcome).toMatchObject({ kind: 'fail', status: 401 });
      expect(appleKeyRequests()).toBe(0);
    });
  });

  describe('when no token is sent', () => {
    it('fails with 401', async () => {
      const { strategy, verify } = createStrategy();
      const outcome = await runStrategy(strategy, { headers: {} });
      expect(outcome).toEqual({ kind: 'fail', challenge: { message: 'no ID token provided' }, status: 401 });
      expect(verify).not.toHaveBeenCalled();
    });
  });

  describe('rejected id tokens', () => {
    it.each([
      { reason: 'is signed with a key Apple did not publish', token: () => signIdToken({}, { key: 'unpublished' }) },
      { reason: 'has expired', token: () => signIdToken({ iat: nowInSeconds() - 1200, exp: nowInSeconds() - 600 }) },
      { reason: 'was issued to another application', token: () => signIdToken({ aud: OTHER_CLIENT_ID }) },
      { reason: 'was not issued by Apple', token: () => signIdToken({ iss: 'https://accounts.google.com' }) },
      {
        reason: 'is signed with an algorithm other than RS256',
        token: () => signIdToken({}, { header: { alg: 'RS512' } }),
      },
      { reason: 'is not a JWT', token: () => 'not-a-jwt' },
    ])('fails with 401 without calling verify when the token $reason', async ({ token }) => {
      const { strategy, verify } = createStrategy();
      const outcome = await runStrategy(strategy, idTokenRequest(token()));
      expect(outcome).toEqual({ kind: 'fail', challenge: { message: expect.any(String) }, status: 401 });
      expect(verify).not.toHaveBeenCalled();
    });
  });

  describe("Apple's signing keys", () => {
    it('are fetched once and reused across authentications', async () => {
      const { strategy } = createStrategy();
      await runStrategy(strategy, idTokenRequest());
      await runStrategy(strategy, idTokenRequest());
      expect(appleKeyRequests()).toBe(1);
    });

    it('are fetched once when requests arrive together', async () => {
      const { strategy } = createStrategy();
      await Promise.all([runStrategy(strategy, idTokenRequest()), runStrategy(strategy, idTokenRequest())]);
      expect(appleKeyRequests()).toBe(1);
    });

    it('are fetched again when a token is signed with a key Apple rotated in', async () => {
      vi.useFakeTimers({ toFake: ['Date'] });
      const { strategy } = createStrategy();
      await runStrategy(strategy, idTokenRequest());

      publishNextKey();
      vi.setSystemTime(Date.now() + 31_000);
      const outcome = await runStrategy(strategy, idTokenRequest(signIdToken({}, { key: 'next' })));

      expect(outcome).toMatchObject({ kind: 'success' });
      expect(appleKeyRequests()).toBe(2);
    });

    it('are fetched again at most every 30 seconds for tokens signed with unknown keys', async () => {
      const { strategy } = createStrategy();
      await runStrategy(strategy, idTokenRequest());
      publishNextKey();
      const outcome = await runStrategy(strategy, idTokenRequest(signIdToken({}, { key: 'next' })));
      expect(outcome).toMatchObject({ kind: 'fail', status: 401 });
      expect(appleKeyRequests()).toBe(1);
    });
  });
});
