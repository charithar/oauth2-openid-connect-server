# charithar/oauth2-openid-connect-server

[![CI](https://github.com/charithar/oauth2-openid-connect-server/actions/workflows/ci.yml/badge.svg)](https://github.com/charithar/oauth2-openid-connect-server/actions/workflows/ci.yml)
[![Latest Version](https://img.shields.io/packagist/v/charithar/oauth2-openid-connect-server.svg)](https://packagist.org/packages/charithar/oauth2-openid-connect-server)
[![Total Downloads](https://img.shields.io/packagist/dt/charithar/oauth2-openid-connect-server.svg)](https://packagist.org/packages/charithar/oauth2-openid-connect-server)
[![PHP Version](https://img.shields.io/badge/php-%3E%3D8.2-777bb4.svg)](composer.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A framework-agnostic OpenID Connect Core 1.0 layer for [league/oauth2-server](https://oauth2.thephpleague.com/), built on PHP 8.2+, PSR-7/PSR-15, and [lcobucci/jwt](https://github.com/lcobucci/jwt) v5.

This is a clean-room implementation built directly on league's own extension points, adding the OAuth2/OIDC surface (revocation, introspection, RP-Initiated Logout, response_mode, key rotation) needed for general-purpose use.

## Install

```bash
composer require charithar/oauth2-openid-connect-server
```

## What this library owns

- **`OidcAuthCodeGrant`** - a drop-in replacement for league's own `AuthCodeGrant` that adds:
  - `nonce` and `auth_time` support (carried inside the authorization code's own encrypted payload, so no extra storage is needed)
  - `response_mode` (`query` / `fragment` / `form_post`) on the authorize-success response
  - a fix for league throwing `invalid_client` on a `redirect_uri` mismatch, which RFC 6749 §5.2 reserves for failed *client* authentication - this now correctly raises `invalid_request`
- **`IdTokenResponse`** - signs and attaches `id_token` via league's own `getExtraParams()` extension point, using `lcobucci/jwt` v5, with support for multiple active signing keys (`kid` rotation)
- **`ClaimExtractor`** + **`StandardClaimSets`** - scope-to-claims resolution for `openid`/`profile`/`email`/`address`/`phone` (OIDC Core §5.4), which never leaks a JWT-registered claim name (avoiding the `sub`-claim collision bug found in the vendor library this replaces)
- **PSR-15 request handlers** for the endpoints league doesn't provide: discovery document, JWKS, a spec-correct Bearer-token UserInfo endpoint, RP-Initiated Logout, RFC 7009 token revocation, and RFC 7662 token introspection
- **`ClientCredentialsMiddleware`** - correctly percent-decodes `client_secret_basic` credentials per RFC 6749 §2.3.1 (league's own Basic-auth reader does not do this)

Everything is interface-based for persistence - there are no bundled repository implementations. You supply league's own repository interfaces plus this library's `UserRepositoryInterface` and `SigningKeyRepositoryInterface`.

## Wiring example

```php
use Charithar\OpenIDConnectServer\ClaimExtractor;
use Charithar\OpenIDConnectServer\ClaimSets\StandardClaimSets;
use Charithar\OpenIDConnectServer\Context\OidcRequestContext;
use Charithar\OpenIDConnectServer\Grants\OidcAuthCodeGrant;
use Charithar\OpenIDConnectServer\ResponseTypes\IdTokenResponse;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Grant\RefreshTokenGrant;

$context = new OidcRequestContext();

$claimExtractor = new ClaimExtractor(StandardClaimSets::all());

$idTokenResponse = new IdTokenResponse(
    $userRepository,        // implements Charithar\OpenIDConnectServer\Repositories\UserRepositoryInterface
    $claimExtractor,
    $signingKeyRepository,  // implements Charithar\OpenIDConnectServer\Keys\SigningKeyRepositoryInterface
    $context,
    'https://issuer.example.com'
);

$authServer = new AuthorizationServer(
    $clientRepository,
    $accessTokenRepository,
    $scopeRepository,
    $privateKey,
    $encryptionKey,
    $idTokenResponse
);

$authCodeGrant = new OidcAuthCodeGrant(
    $context,
    $authCodeRepository,
    $refreshTokenRepository,
    new DateInterval('PT10M')
);

$authServer->enableGrantType($authCodeGrant, new DateInterval('PT1H'));
$authServer->enableGrantType(new RefreshTokenGrant($refreshTokenRepository), new DateInterval('PT1H'));
```

Mount the standard endpoints wherever your router/framework of choice puts them:

```php
use Charithar\OpenIDConnectServer\Discovery\DiscoveryDocument;
use Charithar\OpenIDConnectServer\Discovery\DiscoveryRequestHandler;
use Charithar\OpenIDConnectServer\Jwks\JwksFactory;
use Charithar\OpenIDConnectServer\Jwks\JwksRequestHandler;
use Charithar\OpenIDConnectServer\Keys\SigningAlgorithm;
use Charithar\OpenIDConnectServer\UserInfo\UserInfoRequestHandler;
use Charithar\OpenIDConnectServer\Logout\LogoutRequestHandler;
use Charithar\OpenIDConnectServer\Revocation\TokenRevocationRequestHandler;
use Charithar\OpenIDConnectServer\Introspection\TokenIntrospectionRequestHandler;
use League\OAuth2\Server\ResourceServer;

// GET /.well-known/openid-configuration
$discoveryDocument = new DiscoveryDocument(
    issuer: 'https://issuer.example.com',
    authorizationEndpoint: 'https://issuer.example.com/oauth2/authorize',
    tokenEndpoint: 'https://issuer.example.com/oauth2/token',
    userinfoEndpoint: 'https://issuer.example.com/oauth2/userinfo',
    jwksUri: 'https://issuer.example.com/.well-known/jwks.json',
    scopesSupported: ['openid', 'profile', 'email', 'address', 'phone'],
    claimsSupported: ['sub', 'name', 'email', 'email_verified'],
    idTokenSigningAlgValuesSupported: SigningAlgorithm::valuesSupportedBy($signingKeyRepository),
    endSessionEndpoint: 'https://issuer.example.com/logout',
    revocationEndpoint: 'https://issuer.example.com/oauth2/revoke',
    introspectionEndpoint: 'https://issuer.example.com/oauth2/introspect',
);
$discoveryHandler = new DiscoveryRequestHandler($discoveryDocument, $responseFactory);

// GET /.well-known/jwks.json
$jwksHandler = new JwksRequestHandler(new JwksFactory($signingKeyRepository), $responseFactory);

// UserInfoRequestHandler validates the Bearer token itself, via league's own
// ResourceServer - construct one with the same access token repository and
// public key your resource server / access-token validation already uses.
$resourceServer = new ResourceServer($accessTokenRepository, $publicKey);

// GET/POST /oauth2/userinfo (Bearer token)
$userInfoHandler = new UserInfoRequestHandler($resourceServer, $userRepository, $claimExtractor, $responseFactory);

// GET /logout (RP-Initiated Logout)
$logoutHandler = new LogoutRequestHandler($clientRepository, $signingKeyRepository, 'https://issuer.example.com', $responseFactory, $sessionHandler);
// Optionally cap the hint's age by `iat` (expired hints are otherwise accepted, per RP-Initiated Logout 1.0 §2):
// new LogoutRequestHandler(..., $sessionHandler, new DateInterval('P1D'));

// POST /oauth2/revoke - mount behind ClientCredentialsMiddleware
$revocationHandler = new TokenRevocationRequestHandler($clientRepository, $accessTokenRepository, $refreshTokenRepository, $encryptionKey, $responseFactory);

// POST /oauth2/introspect - mount behind ClientCredentialsMiddleware
$introspectionHandler = new TokenIntrospectionRequestHandler($clientRepository, $accessTokenRepository, $refreshTokenRepository, $encryptionKey, $responseFactory);
```

> **`ClientRepositoryInterface::validateClient()` note:** revocation and introspection aren't tied to any grant, so both handlers call `validateClient($clientId, $clientSecret, null)` - a `null` grant type. If your implementation switches on the third argument (e.g. to restrict a secret to specific grants), make sure it treats `null` as "just verify the secret," not as an unrecognized/rejected case.

## Interfaces you implement

| Interface | Purpose |
|---|---|
| `Repositories\UserRepositoryInterface` | Look up a claims-bearing user by identifier |
| `Keys\SigningKeyRepositoryInterface` | Supply one or more RSA or EC signing keys for id_token signing and JWKS, enabling `kid` rotation (RS256/384/512, ES256/384/512 - see Signing algorithms) |
| `Entities\ClaimsAwareUserEntityInterface` | Your user entity: extends league's `UserEntityInterface`, adds `getClaims(): array` |
| `Entities\ClaimsAwareClientEntityInterface` | Your client entity: extends league's `ClientEntityInterface`, adds `getPostLogoutRedirectUris(): array` |
| `Logout\LogoutSessionHandlerInterface` | *(optional)* Hook for your own session teardown on RP-Initiated Logout; the request it gets carries the validated hint, its `sub` and the client id as `LogoutRequestHandler::ATTRIBUTE_*` attributes. These identify who the hint was *issued to*, not who is calling (anyone holding a copy of a hint can use it), so be careful acting destructively on them alone |

Plus league/oauth2-server's own repository interfaces (`ClientRepositoryInterface`, `AccessTokenRepositoryInterface`, `RefreshTokenRepositoryInterface`, `AuthCodeRepositoryInterface`, `ScopeRepositoryInterface`).

## Not in scope

Hybrid/implicit flow, id_token encryption (JWE), pairwise subject identifiers, a consent screen, dynamic client registration, and front/back-channel logout are deliberately not implemented. Authorization Code (with PKCE, via league's own support) and Refresh Token are the supported grants.

## Signing algorithms

`SigningKeyInterface::getAlgorithm()` selects how id_tokens are signed and what the JWKS publishes: `RS256`/`RS384`/`RS512` for an RSA key, `ES256`/`ES384`/`ES512` for an EC key on P-256/P-384/P-521. The signer is always taken from the key, never from a token's `alg` header, so an `id_token_hint` signed with anything else is rejected. `IdTokenResponse` and `JwksFactory` throw if a key reports an unsupported algorithm or its material doesn't match it (an RSA key advertised as `ES256`, a P-256 key as `ES384`). Pass `SigningAlgorithm::valuesSupportedBy($signingKeyRepository)` to `DiscoveryDocument` as `idTokenSigningAlgValuesSupported` so discovery advertises the active keys' algorithms (the default, `['RS256']`, is only right for RS256-only deployments). EdDSA is not supported.

## Development

```bash
composer install
composer test      # PHPUnit
composer stan       # PHPStan level 8
composer cs-check   # PHP-CS-Fixer (dry-run)
composer cs-fix      # PHP-CS-Fixer (apply)
```

## License

MIT.

## Acknowledgments

Inspired by [steverhoades/oauth2-openid-connect-server](https://github.com/steverhoades/oauth2-openid-connect-server), an OIDC add-on for league/oauth2-server. This library is an independent, clean-room implementation - no code is shared - built to add the OAuth2/OIDC surface and fixes needed for general-purpose use.
