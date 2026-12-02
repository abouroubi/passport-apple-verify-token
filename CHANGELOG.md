# Changelog

## [2.0.0](https://github.com/abouroubi/passport-apple-verify-token/compare/v1.1.1...v2.0.0) (2026-12-02)


### ⚠ BREAKING CHANGES

* report apple key outages as errors and give rejections fixed messages
* reject an empty or non-string clientId at startup
* type the strategy's public api
* publish as an es module
* require node 22.12 and move tests to vitest

### Bug Fixes

* accept the bearer scheme in any case ([5342d23](https://github.com/abouroubi/passport-apple-verify-token/commit/5342d2315d1ed42c1418b0a6698bc2087f04d5f0))
* reject an empty or non-string clientId at startup ([138712f](https://github.com/abouroubi/passport-apple-verify-token/commit/138712f25fbf1c21a91c70c540894612157e75fb))
* report apple key outages as errors and give rejections fixed messages ([25d168f](https://github.com/abouroubi/passport-apple-verify-token/commit/25d168f1ec8b30dd14310eccb16c7156d0286b51))
* report verify callback exceptions as errors like other strategies ([bbe057f](https://github.com/abouroubi/passport-apple-verify-token/commit/bbe057f4bb67fa2e13d1761200efeecf1da44486))
* verify id tokens with jose 6 and cached apple keys ([6356600](https://github.com/abouroubi/passport-apple-verify-token/commit/6356600f1676ed08a4f6bfe6a0355b6988ad629a))


### Miscellaneous Chores

* require node 22.12 and move tests to vitest ([607dbbc](https://github.com/abouroubi/passport-apple-verify-token/commit/607dbbc8152734685a6639d08338c9eda50bf319))


### Code Refactoring

* type the strategy's public api ([6058834](https://github.com/abouroubi/passport-apple-verify-token/commit/60588342252fdc2290e8f8c98b1035bf505f2c03))


### Build System

* publish as an es module ([2155df4](https://github.com/abouroubi/passport-apple-verify-token/commit/2155df433468f6479ab68f030cb1ebffdf5d475e))

## v1.1.0

Requires a `clientId`.

## v1.0.0 – v1.0.2

Initial release.
