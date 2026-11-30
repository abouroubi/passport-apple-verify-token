import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { Strategy } from '../src/index.js';
import type { AppleTokenStrategyOptions, VerifyDone, VerifyFunction, VerifyFunctionWithRequest } from '../src/index.js';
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

const acceptingVerify = () =>
  vi.fn<VerifyFunction>((_parsedToken, _appleId, done: VerifyDone) => done(null, USER, INFO));

function createStrategy(options: Partial<AppleTokenStrategyOptions> = {}, verify = acceptingVerify()) {
  return { strategy: new Strategy({ clientId: CLIENT_ID, ...options }, verify), verify };
}

const idTokenRequest = (token = signIdToken()) => ({ headers: {}, body: { id_token: token } });

describe('Strategy', () => {
  it('is named apple-verify-token', () => {
    expect(createStrategy().strategy.name).toBe('apple-verify-token');
  });

  describe('construction', () => {
    it('throws when no verify callback is given', () => {
      // @ts-expect-error -- JavaScript callers can omit the callback
      expect(() => new Strategy({ clientId: CLIENT_ID })).toThrow(
        'AppleVerifyTokenStrategy requires a verify function',
      );
    });

    it('throws when called with only a verify callback', () => {
      // @ts-expect-error -- the options-less signature is not supported
      expect(() => new Strategy(acceptingVerify())).toThrow(
        'AppleVerifyTokenStrategy requires an options object with a clientId',
      );
    });

    it('throws when no clientId is given', () => {
      // @ts-expect-error -- JavaScript callers can omit the client id
      expect(() => new Strategy({}, acceptingVerify())).toThrow('AppleVerifyTokenStrategy requires a clientId');
    });

    it.each([
      { clientId: '', label: 'an empty string' },
      { clientId: [], label: 'an empty array' },
      { clientId: ['', ''], label: 'an array of empty strings' },
      { clientId: 1234, label: 'not a string' },
    ])('throws when the clientId is $label', ({ clientId }) => {
      // @ts-expect-error -- JavaScript callers can pass any value
      expect(() => new Strategy({ clientId }, acceptingVerify())).toThrow(
        'AppleVerifyTokenStrategy requires a clientId',
      );
    });

    it('ignores empty entries in a clientId array', async () => {
      const { strategy } = createStrategy({ clientId: ['', CLIENT_ID] });
      expect(await runStrategy(strategy, idTokenRequest())).toMatchObject({ kind: 'success' });
    });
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

  describe('tokens that do not identify an Apple account', () => {
    it.each([
      { claims: 'no subject', overrides: { sub: undefined } },
      { claims: 'an empty subject', overrides: { sub: '' } },
      { claims: 'a numeric subject', overrides: { sub: 1234 } },
    ])('fails without calling verify when the token has $claims', async ({ overrides }) => {
      const { strategy, verify } = createStrategy();
      const outcome = await runStrategy(strategy, idTokenRequest(signIdToken(overrides)));
      expect(outcome).toEqual({
        kind: 'fail',
        challenge: { message: 'token does not identify an Apple account' },
        status: 401,
      });
      expect(verify).not.toHaveBeenCalled();
    });

    it.each(['exp', 'iat'])('fails without calling verify when the token has no `%s` claim', async (claim) => {
      const { strategy, verify } = createStrategy();
      const outcome = await runStrategy(strategy, idTokenRequest(signIdToken({ [claim]: undefined })));
      expect(outcome).toMatchObject({ kind: 'fail', status: 401 });
      expect(verify).not.toHaveBeenCalled();
    });
  });

  describe('token values', () => {
    it.each([
      { value: 'empty', req: { headers: {}, body: { id_token: '' }, query: { access_token: '' } } },
      {
        value: 'not strings, such as repeated query parameters',
        req: { headers: {}, query: { id_token: [signIdToken(), signIdToken()], access_token: { nested: 'value' } } },
      },
    ])('are treated as missing when they are $value', async ({ req }) => {
      const outcome = await runStrategy(createStrategy().strategy, req);
      expect(outcome).toEqual({ kind: 'fail', challenge: { message: 'no ID token provided' }, status: 401 });
    });
  });

  describe('passReqToCallback', () => {
    it('passes the request to the verify callback first when true', async () => {
      const verify = vi.fn<VerifyFunctionWithRequest>((_req, _parsedToken, _appleId, done) => done(null, USER));
      const strategy = new Strategy({ clientId: CLIENT_ID, passReqToCallback: true }, verify);
      const req = idTokenRequest();
      await runStrategy(strategy, req);
      expect(verify).toHaveBeenCalledWith(
        req,
        expect.objectContaining({ sub: APPLE_USER_ID }),
        APPLE_USER_ID,
        expect.any(Function),
      );
      expect(strategy.passReqToCallback).toBe(true);
    });

    it('does not pass the request by default', async () => {
      const { strategy, verify } = createStrategy();
      await runStrategy(strategy, idTokenRequest());
      expect(verify).toHaveBeenCalledWith(
        expect.objectContaining({ sub: APPLE_USER_ID }),
        APPLE_USER_ID,
        expect.any(Function),
      );
      expect(strategy.passReqToCallback).toBe(false);
    });
  });

  describe('verify callback outcomes', () => {
    it('reports an error passed to done() as an error', async () => {
      const failure = new Error('database is down');
      const { strategy } = createStrategy(
        {},
        vi.fn<VerifyFunction>((_t, _id, done) => done(failure)),
      );
      expect(await runStrategy(strategy, idTokenRequest())).toEqual({ kind: 'error', error: failure });
    });

    it('fails with 401 and the info passed to done() when no user is returned', async () => {
      const { strategy } = createStrategy(
        {},
        vi.fn<VerifyFunction>((_t, _id, done) => done(null, false, { message: 'account disabled' })),
      );
      expect(await runStrategy(strategy, idTokenRequest())).toEqual({
        kind: 'fail',
        challenge: { message: 'account disabled' },
        status: 401,
      });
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
