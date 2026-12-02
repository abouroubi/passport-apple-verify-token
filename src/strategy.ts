import type { IncomingHttpHeaders } from 'node:http';
import { createRemoteJWKSet, errors, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from 'jose';
import { Strategy } from 'passport-strategy';

// Apple's keys are cached for 10 minutes. A token naming a key the cache lacks triggers
// a refetch, at most every 30 seconds so that made-up key ids cannot flood Apple.
const APPLE_KEYS_CACHE = { cacheMaxAge: 10 * 60_000, cooldownDuration: 30_000 };

/**
 * The parts of an incoming HTTP request the strategy reads tokens from.
 * Express, Fastify and NestJS requests all satisfy it.
 */
export interface TokenRequest {
  headers: IncomingHttpHeaders;
  body?: Record<string, unknown> | null;
  query?: Record<string, unknown>;
  params?: Record<string, unknown>;
}

/** The verified claims of a Sign in with Apple id token, handed to the verify callback. */
export interface ParsedToken {
  /** Apple's unique, stable identifier for the user, scoped to your developer team. */
  sub: string;
  iss: string;
  aud: string | string[];
  exp: number;
  iat: number;
  email?: string;
  /** Apple has sent this as a boolean and as the string `"true"` or `"false"`. */
  email_verified?: boolean | 'true' | 'false';
  /** Apple has sent this as a boolean and as the string `"true"` or `"false"`. */
  is_private_email?: boolean | 'true' | 'false';
  /** 0: unsupported, 1: unknown, 2: likely real. */
  real_user_status?: number;
  nonce?: string;
  nonce_supported?: boolean;
  auth_time?: number;
  [claim: string]: unknown;
}

export type VerifyDone = (error: Error | null, user?: unknown, info?: unknown) => void;
export type VerifyFunction = (parsedToken: ParsedToken, appleId: string, done: VerifyDone) => void;
export type VerifyFunctionWithRequest = (
  req: TokenRequest,
  parsedToken: ParsedToken,
  appleId: string,
  done: VerifyDone,
) => void;

interface CommonOptions {
  /** The client id the id tokens are issued to (your app's bundle id or Services ID), or several. */
  clientId: string | string[];
  /** Where Apple publishes its signing keys. Defaults to `https://appleid.apple.com/auth/keys`. */
  appleIdKeysUrl?: string;
  /** The issuer id tokens must come from. Defaults to `https://appleid.apple.com`. */
  appleIssuer?: string;
}

export interface AppleTokenStrategyOptions extends CommonOptions {
  passReqToCallback?: false;
}

export interface AppleTokenStrategyOptionsWithRequest extends CommonOptions {
  /** Pass the request to the verify callback as its first argument. */
  passReqToCallback: true;
}

type TokenCheck = { valid: true; parsedToken: ParsedToken } | { valid: false; message: string };

type StrategyArguments =
  | [options: AppleTokenStrategyOptions, verify: VerifyFunction]
  | [options: AppleTokenStrategyOptionsWithRequest, verify: VerifyFunctionWithRequest];

/**
 * Passport strategy that authenticates requests carrying a Sign in with Apple id
 * token, verified server side against Apple's published signing keys.
 *
 * @example
 * passport.use(new AppleTokenStrategy(
 *   { clientId: 'com.example.app' },
 *   (parsedToken, appleId, done) => {
 *     User.findOrCreate({ appleId }, (err, user) => done(err, user));
 *   },
 * ));
 */
export class AppleTokenStrategy extends Strategy {
  public name = 'apple-verify-token';
  public readonly clientId: string | string[];
  public readonly appleIdKeysUrl: string;
  public readonly appleIssuer: string;
  public readonly passReqToCallback: boolean;
  private readonly audience: string[];
  private readonly verify: VerifyFunctionWithRequest;
  private readonly appleKeys: JWTVerifyGetKey;

  constructor(options: AppleTokenStrategyOptions, verify: VerifyFunction);
  constructor(options: AppleTokenStrategyOptionsWithRequest, verify: VerifyFunctionWithRequest);
  constructor(...args: StrategyArguments) {
    super();

    const [options, verify] = args;
    if (typeof options !== 'object' || options === null) {
      throw new Error('AppleVerifyTokenStrategy requires an options object with a clientId');
    }
    if (typeof verify !== 'function') {
      throw new Error('AppleVerifyTokenStrategy requires a verify function');
    }
    const audience = toList(options.clientId);
    if (audience.length === 0) {
      throw new Error('AppleVerifyTokenStrategy requires a clientId');
    }

    if (passesRequest(args)) {
      this.verify = args[1];
    } else {
      const verifyWithoutRequest = args[1];
      this.verify = (_req, parsedToken, appleId, done) => verifyWithoutRequest(parsedToken, appleId, done);
    }
    this.passReqToCallback = options.passReqToCallback === true;
    this.clientId = options.clientId;
    this.audience = audience;
    this.appleIdKeysUrl = options.appleIdKeysUrl || 'https://appleid.apple.com/auth/keys';
    this.appleIssuer = options.appleIssuer || 'https://appleid.apple.com';
    this.appleKeys = createRemoteJWKSet(new URL(this.appleIdKeysUrl), APPLE_KEYS_CACHE);
  }

  public authenticate(req: TokenRequest): void {
    const idToken = extractToken(req);
    if (!idToken) {
      this.fail({ message: 'no ID token provided' }, 401);
      return;
    }
    void this.authenticateToken(req, idToken);
  }

  private async authenticateToken(req: TokenRequest, idToken: string): Promise<void> {
    // Passport ignores authenticate()'s return value, so failing to check the token
    // against Apple's keys must be reported through this.error().
    let check: TokenCheck;
    try {
      check = await this.checkIdToken(idToken);
    } catch (err) {
      this.error(toError(err));
      return;
    }
    if (!check.valid) {
      this.fail({ message: check.message }, 401);
      return;
    }
    this.verifyParsedToken(req, check.parsedToken);
  }

  private verifyParsedToken(req: TokenRequest, parsedToken: ParsedToken): void {
    const verified: VerifyDone = (error, user, info) => {
      if (error) {
        this.error(error);
      } else if (!user) {
        this.fail(info, 401);
      } else {
        this.success(user, info);
      }
    };
    try {
      this.verify(req, parsedToken, parsedToken.sub, verified);
    } catch (err) {
      this.error(toError(err));
    }
  }

  /**
   * Verifies the id token's signature against Apple's published keys, and its
   * issuer, audience and expiry. Throws when Apple's keys cannot be fetched.
   */
  private async checkIdToken(idToken: string): Promise<TokenCheck> {
    let payload: JWTPayload;
    try {
      ({ payload } = await jwtVerify(idToken, this.appleKeys, {
        issuer: this.appleIssuer,
        audience: this.audience,
        requiredClaims: ['exp', 'iat'],
        // Apple signs id tokens with RS256 only.
        algorithms: ['RS256'],
      }));
    } catch (err) {
      const message = idTokenRejectionMessage(err);
      if (message === undefined) {
        throw new Error("Could not verify the id token against Apple's signing keys", { cause: err });
      }
      return { valid: false, message };
    }
    return isParsedToken(payload)
      ? { valid: true, parsedToken: { ...payload } }
      : { valid: false, message: 'token does not identify an Apple account' };
  }
}

/**
 * Finds the id token: `id_token`, then `access_token`, in the body, query string,
 * headers or route params, then an `Authorization: Bearer` header.
 */
function extractToken(req: TokenRequest): string | undefined {
  return readTokenParam(req, 'id_token') ?? readTokenParam(req, 'access_token') ?? readBearerToken(req.headers);
}

/** Reads a non-empty string token from the body, query string, headers or route params, in that order. */
function readTokenParam(req: TokenRequest, name: string): string | undefined {
  for (const source of [req.body, req.query, req.headers, req.params]) {
    const value = source?.[name];
    if (typeof value === 'string' && value !== '') {
      return value;
    }
  }
  return undefined;
}

/** The auth scheme is case-insensitive (RFC 9110 §11.1). */
function readBearerToken(headers: IncomingHttpHeaders): string | undefined {
  return /^Bearer +(\S+)$/i.exec(headers.authorization?.trim() ?? '')?.[1];
}

/** The non-empty strings in a client id option, which JavaScript callers may pass in any shape. */
function toList(value: unknown): string[] {
  const values: unknown[] = Array.isArray(value) ? value : [value];
  return values.filter((item): item is string => typeof item === 'string' && item !== '');
}

function passesRequest(
  args: StrategyArguments,
): args is [AppleTokenStrategyOptionsWithRequest, VerifyFunctionWithRequest] {
  return args[0].passReqToCallback === true;
}

/** jwtVerify() has checked `iss`, `aud`, `exp` and `iat`; only the subject is left to check. */
function isParsedToken(claims: object): claims is ParsedToken {
  const sub: unknown = Reflect.get(claims, 'sub');
  return typeof sub === 'string' && sub !== '';
}

function toError(err: unknown): Error {
  return err instanceof Error ? err : new Error(String(err));
}

// jose fetches Apple's keys while verifying the token, so it raises both token
// rejections and failures to reach Apple. Only these errors mean the token is bad.
const MALFORMED = 'id token is malformed';
const INVALID_SIGNATURE = 'id token signature is invalid';

const TOKEN_REJECTIONS: ReadonlyMap<string, string> = new Map([
  [errors.JWTExpired.code, 'id token has expired'],
  [errors.JWSSignatureVerificationFailed.code, INVALID_SIGNATURE],
  [errors.JWKSNoMatchingKey.code, INVALID_SIGNATURE],
  [errors.JWKSMultipleMatchingKeys.code, INVALID_SIGNATURE],
  [errors.JOSEAlgNotAllowed.code, INVALID_SIGNATURE],
  [errors.JWSInvalid.code, MALFORMED],
  [errors.JWTInvalid.code, MALFORMED],
  [errors.JOSENotSupported.code, MALFORMED],
]);

const CLAIM_REJECTIONS: ReadonlyMap<string, string> = new Map([
  ['iss', 'id token was not issued by Apple'],
  ['aud', 'id token was not issued to an allowed audience'],
  ['nbf', 'id token is not valid yet'],
  ['exp', MALFORMED],
  ['iat', MALFORMED],
]);

/** The failure message for an error that rejects the token, or `undefined` for any other error. */
function idTokenRejectionMessage(err: unknown): string | undefined {
  if (err instanceof errors.JWTClaimValidationFailed) {
    return CLAIM_REJECTIONS.get(err.claim) ?? 'invalid id token';
  }
  return err instanceof errors.JOSEError ? TOKEN_REJECTIONS.get(err.code) : undefined;
}
