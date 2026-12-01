# Changelog

All notable changes to this project are documented here. This project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.1] - 2026-12-02

### Added

- `SigningAlgorithm::valuesSupportedBy(SigningKeyRepositoryInterface)` returns the distinct algorithms of the active keys, for `DiscoveryDocument`'s `id_token_signing_alg_values_supported`.

### Changed

- `SigningAlgorithm::ecCoordinateLength()` returns `null` for RSA algorithms (was `0`).

## [0.2.0] - 2026-12-02

### Added

- RS384/RS512 and ES256/ES384/ES512 signing keys (`Keys\SigningAlgorithm`). `IdTokenResponse` signs and `LogoutRequestHandler` verifies `id_token_hint` with the algorithm the key reports; `JwksFactory` publishes EC keys as `kty: EC` with `crv`/`x`/`y`. A key whose material doesn't match its algorithm now throws instead of being published.
- `LogoutRequestHandler` takes an optional `?DateInterval $maxHintAge` (last constructor argument, default `null` = no limit). When set, an `id_token_hint` whose `iat` is older than that, or that has no `iat`, is rejected (403). Hints travel in query strings and leak via access logs and `Referer`; this bounds how long a leaked one stays usable.
- `LogoutRequestHandler` passes what the validated `id_token_hint` identified to `LogoutSessionHandlerInterface::terminate()` as request attributes (`ATTRIBUTE_ID_TOKEN_HINT`, `ATTRIBUTE_SUBJECT`, `ATTRIBUTE_CLIENT_ID`), so a session handler can e.g. revoke that user's refresh tokens for that client without a session cookie. The interface is unchanged.

### Changed

- `JwksFactory` now throws when a key reports an unsupported algorithm or its material doesn't match it (previously it published the key anyway).

### Fixed

- `LogoutRequestHandler` no longer rejects an expired `id_token_hint` (403). id_tokens typically expire within minutes, so RP-Initiated Logout broke shortly after login; per RP-Initiated Logout 1.0 §2 the OP SHOULD accept them even when `exp` has passed. Signature and issuer are still verified.

## [0.1.0] - 2026-09-04

Initial public release. Requires PHP 8.2+.

### Added

- `Grants\OidcAuthCodeGrant` - authorization_code grant with OIDC `nonce`/`auth_time` support, `response_mode` (`query`/`fragment`/`form_post`), and a fix for league/oauth2-server raising `invalid_client` instead of `invalid_request` on a `redirect_uri` mismatch (RFC 6749 §5.2).
- `ResponseTypes\IdTokenResponse` - signs and attaches `id_token` via `lcobucci/jwt` v5, with `kid`-based multi-key rotation support (RS256 only - see README Limitations).
- `ClaimExtractor` + `ClaimSets\StandardClaimSets` - scope-to-claims resolution for the standard `openid`/`profile`/`email`/`address`/`phone` scopes (OIDC Core §5.4), always excluding JWT-registered claim names.
- PSR-15 request handlers: `Discovery\DiscoveryRequestHandler`, `Jwks\JwksRequestHandler`, `UserInfo\UserInfoRequestHandler` (Bearer-token, spec-correct), `Logout\LogoutRequestHandler` (RP-Initiated Logout), `Revocation\TokenRevocationRequestHandler` (RFC 7009), `Introspection\TokenIntrospectionRequestHandler` (RFC 7662).
- `ClientAuthentication\ClientCredentialsMiddleware` - RFC 6749 §2.3.1-compliant percent-decoding of `client_secret_basic` credentials.
- Interfaces for persistence: `Repositories\UserRepositoryInterface`, `Keys\SigningKeyRepositoryInterface`, `Entities\ClaimsAwareUserEntityInterface`, `Entities\ClaimsAwareClientEntityInterface`, `Logout\LogoutSessionHandlerInterface`.

### Known limitations

- RS256 signing keys only (see README Limitations).
- No hybrid/implicit flow, id_token encryption (JWE), pairwise subject identifiers, consent screen, dynamic client registration, or front/back-channel logout (see README "Not in scope (v1)").
