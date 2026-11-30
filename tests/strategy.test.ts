import { describe, expect, it, vi } from 'vitest';
import { Strategy } from '../src';
import { runStrategy } from './helpers/run-strategy';

const USER = { id: '1234' };
const INFO = { scope: 'read' };
const TOKEN = '123456790-POIHANPRI-KNJYHHKIIH';

function createStrategy(clientId: string | string[] = 'DUMMY_CLIENT_ID') {
  const verify = vi.fn((_parsedToken: unknown, _appleId: unknown, done: (...args: unknown[]) => void) =>
    done(null, USER, INFO),
  );
  const strategy = new Strategy({ clientId }, verify);
  const verifyAppleToken = vi.spyOn(strategy, 'verifyAppleToken').mockResolvedValue({ sub: 'apple-user' });
  return { strategy, verify, verifyAppleToken };
}

describe('Strategy', () => {
  it('is named apple-verify-token', () => {
    expect(createStrategy().strategy.name).toBe('apple-verify-token');
  });

  it('throws if constructed without a verify callback', () => {
    expect(() => new Strategy({})).toThrow('AppleVerifyTokenStrategy requires a verify function');
  });

  it.each([
    { source: 'id_token as a query parameter', req: { headers: {}, query: { id_token: TOKEN } } },
    { source: 'access_token as a query parameter', req: { headers: {}, query: { access_token: TOKEN } } },
    { source: 'id_token as a body parameter', req: { headers: {}, body: { id_token: TOKEN } } },
    { source: 'access_token as a body parameter', req: { headers: {}, body: { access_token: TOKEN } } },
    { source: 'a bearer authorization header', req: { headers: { authorization: `Bearer ${TOKEN}` } } },
  ])('authenticates a token sent as $source', async ({ req }) => {
    const { strategy, verify, verifyAppleToken } = createStrategy();
    const outcome = await runStrategy(strategy, req);
    expect(outcome).toEqual({ kind: 'success', user: USER, info: INFO });
    expect(verifyAppleToken).toHaveBeenCalledWith(TOKEN);
    expect(verify).toHaveBeenCalledWith({ sub: 'apple-user' }, 'apple-user', expect.any(Function));
  });

  it('authenticates when clientId is an array', async () => {
    const { strategy } = createStrategy(['DUMMY_CLIENT_ID_1', 'DUMMY_CLIENT_ID_2']);
    const outcome = await runStrategy(strategy, { headers: {}, body: { access_token: TOKEN } });
    expect(outcome).toEqual({ kind: 'success', user: USER, info: INFO });
  });

  it('fails with 401 when no token is sent', async () => {
    const { strategy, verifyAppleToken } = createStrategy();
    const outcome = await runStrategy(strategy, { headers: {} });
    expect(outcome).toEqual({ kind: 'fail', challenge: { message: 'no ID token provided' }, status: 401 });
    expect(verifyAppleToken).not.toHaveBeenCalled();
  });

  it('fails with 401 and the verification message when the token is rejected', async () => {
    const { strategy, verify, verifyAppleToken } = createStrategy();
    verifyAppleToken.mockRejectedValue(new Error('Error message'));
    const outcome = await runStrategy(strategy, { headers: {}, body: { access_token: TOKEN } });
    expect(outcome).toEqual({ kind: 'fail', challenge: { message: 'Error message' }, status: 401 });
    expect(verify).not.toHaveBeenCalled();
  });
});
