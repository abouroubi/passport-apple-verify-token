import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { Strategy } from '../src/index.js';
import type { AppleTokenStrategyOptions, VerifyDone, VerifyFunction, VerifyFunctionWithRequest } from '../src/index.js';
import {
  APPLE_ISSUER,
  APPLE_KEYS_URL,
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
import { captureProcessErrors } from './helpers/capture-process-errors.js';
import { collectOutcomes, runStrategy } from './helpers/run-strategy.js';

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

    it('accepts a token issued to several audiences when one is allowed', async () => {
      const { strategy } = createStrategy();
      const outcome = await runStrategy(strategy, idTokenRequest(signIdToken({ aud: [OTHER_CLIENT_ID, CLIENT_ID] })));
      expect(outcome).toMatchObject({ kind: 'success' });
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
      expect(outcome).toEqual({ kind: 'fail', challenge: { message: 'id token signature is invalid' }, status: 401 });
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
      {
        reason: 'is signed with a key Apple did not publish',
        token: () => signIdToken({}, { key: 'unpublished' }),
        message: 'id token signature is invalid',
      },
      {
        reason: 'names a signing key Apple does not publish',
        token: () => signIdToken({}, { header: { kid: 'unknown-key' } }),
        message: 'id token signature is invalid',
      },
      {
        reason: 'is signed with an algorithm other than RS256',
        token: () => signIdToken({}, { header: { alg: 'RS512' } }),
        message: 'id token signature is invalid',
      },
      {
        reason: 'has expired',
        token: () => signIdToken({ iat: nowInSeconds() - 1200, exp: nowInSeconds() - 600 }),
        message: 'id token has expired',
      },
      {
        reason: 'is not valid yet',
        token: () => signIdToken({ nbf: nowInSeconds() + 600 }),
        message: 'id token is not valid yet',
      },
      {
        reason: 'was issued to another application',
        token: () => signIdToken({ aud: OTHER_CLIENT_ID }),
        message: 'id token was not issued to an allowed audience',
      },
      {
        reason: 'was not issued by Apple',
        token: () => signIdToken({ iss: 'https://accounts.google.com' }),
        message: 'id token was not issued by Apple',
      },
      { reason: 'has no expiry', token: () => signIdToken({ exp: undefined }), message: 'id token is malformed' },
      { reason: 'has no issue time', token: () => signIdToken({ iat: undefined }), message: 'id token is malformed' },
      {
        reason: 'has a non-numeric expiry',
        token: () => signIdToken({ exp: 'tomorrow' }),
        message: 'id token is malformed',
      },
      {
        reason: 'declares the HS256 algorithm, which would verify against a public key',
        token: () => signIdToken({}, { header: { alg: 'HS256' } }),
        message: 'id token signature is invalid',
      },
      {
        reason: 'is unsigned',
        token: () =>
          `${signIdToken({}, { header: { alg: 'none' } })
            .split('.')
            .slice(0, 2)
            .join('.')}.`,
        message: 'id token signature is invalid',
      },
      {
        reason: 'has a header that is not valid base64url JSON',
        token: () => `%%%.${signIdToken().split('.').slice(1).join('.')}`,
        message: 'id token is malformed',
      },
      {
        reason: 'is issued to several audiences, none of them allowed',
        token: () => signIdToken({ aud: [OTHER_CLIENT_ID, 'com.third.app'] }),
        message: 'id token was not issued to an allowed audience',
      },
      { reason: 'is not a JWT', token: () => 'not-a-jwt', message: 'id token is malformed' },
      {
        reason: 'has a payload that is not JSON',
        token: () => signIdToken({}, { rawPayload: 'not json' }),
        message: 'id token is malformed',
      },
      {
        reason: 'has a payload that does not match its signature',
        token: () =>
          `${signIdToken().split('.')[0]}.${Buffer.from('{"sub":"someone"}').toString('base64url')}.${signIdToken().split('.')[2]}`,
        message: 'id token signature is invalid',
      },
    ])('fails with 401 without calling verify when the token $reason', async ({ token, message }) => {
      const { strategy, verify } = createStrategy();
      const outcome = await runStrategy(strategy, idTokenRequest(token()));
      expect(outcome).toEqual({ kind: 'fail', challenge: { message }, status: 401 });
      expect(verify).not.toHaveBeenCalled();
    });

    it('never puts the token or its claims in the failure message', async () => {
      const { strategy } = createStrategy();
      const outcome = await runStrategy(strategy, idTokenRequest(signIdToken({ aud: OTHER_CLIENT_ID })));
      expect(JSON.stringify(outcome)).not.toMatch(/ada@privaterelay|001234|someone-else/);
    });
  });

  describe("when Apple's signing keys cannot be fetched", () => {
    it.each([
      {
        failure: 'the key endpoint answers with a server error',
        response: () => new HttpResponse(null, { status: 500 }),
      },
      { failure: 'the key endpoint cannot be reached', response: () => HttpResponse.error() },
      {
        failure: 'the key endpoint answers with invalid JSON',
        response: () => new HttpResponse('<html>', { status: 200 }),
      },
      {
        failure: 'the key endpoint answers with an invalid key set',
        response: () => HttpResponse.json({ keys: 'none' }),
      },
    ])('reports an error instead of failing when $failure', async ({ response }) => {
      appleServer.use(http.get(APPLE_KEYS_URL, response));
      const { strategy, verify } = createStrategy();
      const outcome = await runStrategy(strategy, idTokenRequest());
      expect(outcome).toEqual({
        kind: 'error',
        error: new Error("Could not verify the id token against Apple's signing keys"),
      });
      expect(verify).not.toHaveBeenCalled();
    });

    it('keeps the underlying error as the cause', async () => {
      appleServer.use(http.get(APPLE_KEYS_URL, () => new HttpResponse(null, { status: 503 })));
      const outcome = await runStrategy(createStrategy().strategy, idTokenRequest());
      expect(outcome).toMatchObject({ kind: 'error', error: { cause: expect.any(Error) } });
    });

    it('recovers once Apple answers again', async () => {
      appleServer.use(http.get(APPLE_KEYS_URL, () => new HttpResponse(null, { status: 503 }), { once: true }));
      const { strategy } = createStrategy();
      expect(await runStrategy(strategy, idTokenRequest())).toMatchObject({ kind: 'error' });
      expect(await runStrategy(strategy, idTokenRequest())).toMatchObject({ kind: 'success' });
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
  });

  describe('the Authorization header', () => {
    it.each(['Bearer', 'bearer', 'BEARER'])('accepts the `%s` scheme, which is case-insensitive', async (scheme) => {
      const outcome = await runStrategy(createStrategy().strategy, {
        headers: { authorization: `${scheme} ${signIdToken()}` },
      });
      expect(outcome).toMatchObject({ kind: 'success' });
    });

    it('tolerates extra whitespace around the Bearer credentials', async () => {
      const outcome = await runStrategy(createStrategy().strategy, {
        headers: { authorization: `  Bearer   ${signIdToken()}  ` },
      });
      expect(outcome).toMatchObject({ kind: 'success' });
    });

    it('prefers an `id_token` parameter over the Bearer header', async () => {
      const { strategy, verify } = createStrategy();
      await runStrategy(strategy, {
        headers: { authorization: `Bearer ${signIdToken({ sub: 'from-header' })}` },
        body: { id_token: signIdToken({ sub: 'from-body' }) },
      });
      expect(verify).toHaveBeenCalledWith(expect.anything(), 'from-body', expect.any(Function));
    });

    it.each(['Bearer', 'Bearer ', 'Bearer a b', 'Basic dXNlcjpwYXNz', 'Token abc'])(
      'treats `%s` as no token',
      async (authorization) => {
        const outcome = await runStrategy(createStrategy().strategy, { headers: { authorization } });
        expect(outcome).toEqual({ kind: 'fail', challenge: { message: 'no ID token provided' }, status: 401 });
      },
    );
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

    it('reports an exception thrown by the verify callback as a single error', async () => {
      const failure = new Error('bug in verify');
      const { strategy } = createStrategy(
        {},
        vi.fn<VerifyFunction>(() => {
          throw failure;
        }),
      );
      const outcome = await runStrategy(strategy, idTokenRequest());
      expect(outcome).toEqual({ kind: 'error', error: failure });
    });

    it('wraps a non-Error thrown by the verify callback in an Error', async () => {
      const { strategy } = createStrategy(
        {},
        vi.fn<VerifyFunction>(() => {
          // eslint-disable-next-line @typescript-eslint/only-throw-error -- simulating careless user code
          throw 'plain string';
        }),
      );
      const outcome = await runStrategy(strategy, idTokenRequest());
      expect(outcome).toEqual({ kind: 'error', error: new Error('plain string') });
    });

    describe('when done() is called more than once', () => {
      it('reports each done() call to Passport, as other Passport strategies do', async () => {
        const { strategy } = createStrategy(
          {},
          vi.fn<VerifyFunction>((_t, _id, done) => {
            done(null, USER, INFO);
            done(null, false, { message: 'second call' });
          }),
        );
        const { result, processErrors } = await captureProcessErrors(() =>
          collectOutcomes(strategy, idTokenRequest(), { expected: 2 }),
        );
        expect(result).toEqual([
          { kind: 'success', user: USER, info: INFO },
          { kind: 'fail', challenge: { message: 'second call' }, status: 401 },
        ]);
        expect(processErrors).toEqual([]);
      });

      it('reports a done() call made after the first outcome on a later tick', async () => {
        const { strategy } = createStrategy(
          {},
          vi.fn<VerifyFunction>((_t, _id, done) => {
            done(null, USER, INFO);
            setImmediate(() => done(null, false));
          }),
        );
        const { result, processErrors } = await captureProcessErrors(() =>
          collectOutcomes(strategy, idTokenRequest(), { expected: 2 }),
        );
        expect(result).toEqual([
          { kind: 'success', user: USER, info: INFO },
          { kind: 'fail', challenge: undefined, status: 401 },
        ]);
        expect(processErrors).toEqual([]);
      });

      it('reports an exception thrown after done() as an error', async () => {
        const lateFailure = new Error('bug after done');
        const { strategy } = createStrategy(
          {},
          vi.fn<VerifyFunction>((_t, _id, done) => {
            done(null, USER, INFO);
            throw lateFailure;
          }),
        );
        const { result, processErrors } = await captureProcessErrors(() =>
          collectOutcomes(strategy, idTokenRequest(), { expected: 2 }),
        );
        expect(result).toEqual([
          { kind: 'success', user: USER, info: INFO },
          { kind: 'error', error: lateFailure },
        ]);
        expect(processErrors).toEqual([]);
      });

      // The shape of the verify callback @nestjs/passport builds around a strategy's
      // validate(): it awaits validate() and then calls done() with its return value,
      // even when validate() already called done() itself.
      const wrapLikeNestJs =
        (validate: (...params: Parameters<VerifyFunction>) => unknown): VerifyFunction =>
        (parsedToken, appleId, done) => {
          void (async () => {
            try {
              done(null, await validate(parsedToken, appleId, done));
            } catch (err) {
              done(err instanceof Error ? err : new Error(String(err)), null);
            }
          })();
        };

      it('never throws into a wrapper that calls done() again after verify did', async () => {
        const { strategy } = createStrategy(
          {},
          vi.fn<VerifyFunction>(
            wrapLikeNestJs((_t, _id, done) => {
              done(null, USER, INFO);
            }),
          ),
        );
        const { result, processErrors } = await captureProcessErrors(() =>
          collectOutcomes(strategy, idTokenRequest(), { expected: 2 }),
        );
        expect(result).toEqual([
          { kind: 'success', user: USER, info: INFO },
          { kind: 'fail', challenge: undefined, status: 401 },
        ]);
        expect(processErrors).toEqual([]);
      });

      it('reports an error passed to done(), then the done() call the wrapper makes', async () => {
        const failure = new Error('database is down');
        const { strategy } = createStrategy(
          {},
          vi.fn<VerifyFunction>(
            wrapLikeNestJs((_t, _id, done) => {
              done(failure);
            }),
          ),
        );
        const { result, processErrors } = await captureProcessErrors(() =>
          collectOutcomes(strategy, idTokenRequest(), { expected: 2 }),
        );
        expect(result).toEqual([
          { kind: 'error', error: failure },
          { kind: 'fail', challenge: undefined, status: 401 },
        ]);
        expect(processErrors).toEqual([]);
      });

      it('reports a single outcome when the wrapped verify returns the user instead of calling done()', async () => {
        const { strategy } = createStrategy({}, vi.fn<VerifyFunction>(wrapLikeNestJs(() => USER)));
        const outcome = await runStrategy(strategy, idTokenRequest());
        expect(outcome).toEqual({ kind: 'success', user: USER, info: undefined });
      });
    });

    describe('when an exception escapes after an outcome', () => {
      const throwingOnFirst = (failure: Error) => {
        let thrown = false;
        return () => {
          if (!thrown) {
            thrown = true;
            throw failure;
          }
        };
      };

      it('reports an exception thrown while reporting a done() call as an error, as passport-local does', async () => {
        const downstreamFailure = new Error('route handler failed');
        const { strategy } = createStrategy();
        const { result, processErrors } = await captureProcessErrors(() =>
          collectOutcomes(strategy, idTokenRequest(), { expected: 2, onOutcome: throwingOnFirst(downstreamFailure) }),
        );
        expect(result).toEqual([
          { kind: 'success', user: USER, info: INFO },
          { kind: 'error', error: downstreamFailure },
        ]);
        expect(processErrors).toEqual([]);
      });

      it('throws an exception raised while failing a missing token to the caller of authenticate(), as passport-local does', async () => {
        const downstreamFailure = new Error('failure handler failed');
        const { strategy } = createStrategy();
        await expect(
          collectOutcomes(strategy, { headers: {} }, { expected: 1, onOutcome: throwingOnFirst(downstreamFailure) }),
        ).rejects.toBe(downstreamFailure);
      });

      it('leaves an exception thrown while failing a rejected token unhandled, without reporting an error', async () => {
        const downstreamFailure = new Error('failure handler failed');
        const { strategy } = createStrategy();
        const { result, processErrors } = await captureProcessErrors(() =>
          collectOutcomes(strategy, idTokenRequest(signIdToken({}, { key: 'unpublished' })), {
            expected: 1,
            onOutcome: throwingOnFirst(downstreamFailure),
          }),
        );
        expect(result).toMatchObject([{ kind: 'fail', status: 401 }]);
        expect(processErrors).toEqual([downstreamFailure]);
      });

      it('leaves a rejection from an async verify callback unhandled, as other Passport strategies do', async () => {
        const lateFailure = new Error('bug after done');
        // A plain function rather than vi.fn(): a mock subscribes to the promise it returns,
        // which would mark the rejection as handled.
        // eslint-disable-next-line @typescript-eslint/no-misused-promises -- simulating careless user code
        const asyncVerify: VerifyFunction = async (_t, _id, done) => {
          done(null, USER, INFO);
          await Promise.resolve();
          throw lateFailure;
        };
        const strategy = new Strategy({ clientId: CLIENT_ID }, asyncVerify);
        const { result, processErrors } = await captureProcessErrors(() =>
          collectOutcomes(strategy, idTokenRequest(), { expected: 1 }),
        );
        expect(result).toEqual([{ kind: 'success', user: USER, info: INFO }]);
        expect(processErrors).toEqual([lateFailure]);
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
