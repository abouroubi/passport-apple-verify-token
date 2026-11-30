# passport-apple-verify-token

[![npm version](https://img.shields.io/npm/v/passport-apple-verify-token.svg)](https://www.npmjs.com/package/passport-apple-verify-token)
[![License](https://img.shields.io/npm/l/passport-apple-verify-token.svg)](LICENSE)

[Passport](https://www.passportjs.org/) strategy that authenticates requests carrying a [Sign in with Apple](https://developer.apple.com/sign-in-with-apple/) **id token**, verified server side against Apple's published signing keys.

Use it when a client (an iOS app, an Android or web app using Sign in with Apple JS) signs the user in with Apple and sends the resulting id token to your API.

## Installation

```bash
npm install passport-apple-verify-token
```

Requires Node.js 22.12 or later. The package is an ES module; CommonJS apps can still `require()` it, which Node supports from 22.12.

## Usage

### Configure the strategy

```js
import { Strategy as AppleTokenStrategy } from 'passport-apple-verify-token';

passport.use(
  new AppleTokenStrategy(
    {
      // The client id the tokens are issued to: your app's bundle id, or the
      // Services ID for Sign in with Apple JS. An array when several clients call your API.
      clientId: process.env.APPLE_CLIENT_ID,
    },
    (parsedToken, appleId, done) => {
      User.findOrCreate({ appleId }, (err, user) => done(err, user));
    },
  ),
);
```

`parsedToken` holds the verified claims of the id token (`sub`, `email`, `email_verified`, `is_private_email`, `nonce`, …). `appleId` is its `sub`, the user's stable Apple id for your developer team.

Apple only sends the user's name to the client, and only the first time they sign in: it is never in the id token. If you need it, have the client send it alongside the token and set `passReqToCallback` to read it.

TypeScript:

```ts
import { Strategy as AppleTokenStrategy, type VerifyFunction } from 'passport-apple-verify-token';

const verify: VerifyFunction = (parsedToken, appleId, done) => {
  /* ... */
};
passport.use(new AppleTokenStrategy({ clientId: ['com.example.app', 'com.example.web'] }, verify));
```

#### Options

| Option              | Description                                                                                                               |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `clientId`          | **Required.** The client id tokens must be issued to, or an array of them. The strategy throws at startup if it is empty. |
| `passReqToCallback` | When `true`, the verify callback receives the request first: `(req, parsedToken, appleId, done)`.                         |
| `appleIdKeysUrl`    | Where Apple publishes its signing keys. Defaults to `https://appleid.apple.com/auth/keys`.                                |
| `appleIssuer`       | The issuer tokens must come from. Defaults to `https://appleid.apple.com`.                                                |

### Authenticate requests

```js
app.post('/auth/apple', passport.authenticate('apple-verify-token', { session: false }), (req, res) => {
  res.json(req.user);
});
```

### Sending the token

The strategy looks for the id token in this order:

1. `id_token` in the body, query string, headers or route params;
2. `access_token` in the same places, a name kept for clients of v1;
3. an `Authorization: Bearer <token>` header.

```http
POST /auth/apple
Content-Type: application/json

{ "id_token": "eyJraWQiOiJXNldjT0tC..." }
```

With Sign in with Apple JS in `form_post` mode, Apple posts the `id_token` field to your redirect URL as a form, so parse URL-encoded bodies on that route.

### How tokens are verified

The token's RS256 signature is checked against Apple's published keys, along with its issuer, audience and expiry. The keys are fetched on first use and cached for 10 minutes. A token signed with a key the cache does not have triggers an earlier refetch, at most every 30 seconds, so for up to 30 seconds after Apple rotates its keys, tokens signed with the new key can be rejected.

The strategy does not check `nonce`. If your client sends one to Apple, compare it with `parsedToken.nonce` in the verify callback.

A missing or rejected token fails authentication with `401`. If Apple's keys cannot be fetched, the strategy reports an error instead (Passport answers `500`), so an outage is never mistaken for a bad token.

When a token is rejected, the strategy passes Passport an info object whose `message` says why, such as `id token has expired`. It never contains the token or its claims, so it is safe to log, but show end users a generic message.

## Migrating from v1

- **Node.js 22.12 or later** is required.
- **The package is an ES module.** `import` it, or `require()` it from CommonJS. A CommonJS TypeScript project needs `"module": "nodenext"` (TypeScript 5.8 or later) or `"module": "commonjs"` to compile the import.
- **`clientId` must hold a client id.** Besides a missing `clientId`, the constructor now rejects an empty string, an empty array, an array of empty strings and non-string values.
- **Apple outages are errors, not failures.** When Apple's keys cannot be fetched, the strategy calls `error()` (HTTP 500) instead of `fail()` (HTTP 401). An exception thrown by the verify callback is also reported as an error.
- **Failure messages are fixed strings** such as `id token has expired` and `id token was not issued to an allowed audience`, instead of the underlying library's messages.
- **Tokens must be complete.** A token without a `sub`, `exp` or `iat` claim, or not signed with RS256, fails authentication.
- **Types:** `ParsedToken` and `TokenRequest` describe the verified claims and the request; `verify` and `verifyAppleToken` are no longer public.

## Credits

Created by [Abdou Bouroubi](https://github.com/abouroubi).

## License

[MIT](LICENSE)
