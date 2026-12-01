<?php

declare(strict_types=1);

namespace Charithar\OpenIDConnectServer\Logout;

use Charithar\OpenIDConnectServer\Entities\ClaimsAwareClientEntityInterface;
use Charithar\OpenIDConnectServer\Keys\SigningAlgorithm;
use Charithar\OpenIDConnectServer\Keys\SigningKeyRepositoryInterface;
use DateInterval;
use DateTimeImmutable;

use function in_array;
use function is_string;

use Lcobucci\Clock\SystemClock;
use Lcobucci\JWT\Encoding\CannotDecodeContent;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Token\InvalidTokenStructure;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\Token\UnsupportedHeaderFound;
use Lcobucci\JWT\UnencryptedToken;
use Lcobucci\JWT\Validation\Constraint\IssuedBy;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\RequiredConstraintsViolated;
use Lcobucci\JWT\Validation\Validator;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

use function rawurlencode;
use function str_contains;

/**
 * OIDC RP-Initiated Logout 1.0. Validates id_token_hint (signature and
 * issuer, deliberately not expiry - see handle()), resolves the client from
 * its `aud` claim, and only redirects to a post_logout_redirect_uri that
 * client has explicitly registered - an unregistered or missing redirect
 * target still logs the user out (via LogoutSessionHandlerInterface) but
 * responds 200 instead of redirecting, rather than becoming an open redirect.
 *
 * Optionally, $maxHintAge caps how old (by `iat`) an accepted hint may be.
 * Hints travel in GET query strings and so leak through access logs and
 * `Referer`; without a cap a leaked hint stays usable for as long as its
 * signing key is active. Default null keeps that unbounded behavior.
 *
 * The request handed to LogoutSessionHandlerInterface::terminate() carries
 * what the validated id_token_hint identified, as request attributes, so the
 * session handler can act on that user/client pair (e.g. revoke their refresh
 * tokens) even when no local session cookie reaches this endpoint.
 * Those attributes describe who the hint was issued to, not who is calling:
 * see LogoutSessionHandlerInterface::terminate() before acting on them.
 */
final class LogoutRequestHandler implements RequestHandlerInterface
{
    /**
     * The validated id_token_hint (Lcobucci\JWT\UnencryptedToken).
     *
     * Identifies who the hint was issued to, not who made the request; see
     * LogoutSessionHandlerInterface::terminate().
     */
    public const ATTRIBUTE_ID_TOKEN_HINT = 'oidc_logout_id_token_hint';

    /**
     * `sub` of the validated id_token_hint (string), when present.
     *
     * The user the hint was issued to, not necessarily the caller; see
     * LogoutSessionHandlerInterface::terminate().
     */
    public const ATTRIBUTE_SUBJECT = 'oidc_logout_subject';

    /**
     * Identifier of the client resolved from the hint's `aud` (string).
     */
    public const ATTRIBUTE_CLIENT_ID = 'oidc_logout_client_id';

    /**
     * @param non-empty-string $issuer
     * @param DateInterval|null $maxHintAge Reject hints whose `iat` is older
     *                                      than this (or that carry no `iat`).
     *                                      Null: no age limit.
     */
    public function __construct(
        private readonly ClientRepositoryInterface $clientRepository,
        private readonly SigningKeyRepositoryInterface $signingKeyRepository,
        private readonly string $issuer,
        private readonly ResponseFactoryInterface $responseFactory,
        private readonly ?LogoutSessionHandlerInterface $sessionHandler = null,
        private readonly ?DateInterval $maxHintAge = null
    ) {
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $queryParams = $request->getQueryParams();
        $idTokenHint = $queryParams['id_token_hint'] ?? null;
        $postLogoutRedirectUri = $queryParams['post_logout_redirect_uri'] ?? null;
        $state = $queryParams['state'] ?? null;

        if (! is_string($idTokenHint) || $idTokenHint === '') {
            return $this->responseFactory->createResponse(400);
        }

        try {
            $token = (new Parser(new JoseEncoder()))->parse($idTokenHint);
        } catch (CannotDecodeContent | InvalidTokenStructure | UnsupportedHeaderFound) {
            return $this->responseFactory->createResponse(403);
        }

        // Lcobucci\JWT\Token\Parser (constructed above, not injectable) only
        // ever returns Token\Plain, which implements UnencryptedToken - a
        // JWE ("enc" header) is rejected earlier, inside parse() itself. This
        // narrows the type for static analysis and guards against a future
        // change to that behavior; it can't be exercised by a test without
        // mocking a Parser this class doesn't accept as a dependency.
        // @codeCoverageIgnoreStart
        if (! $token instanceof UnencryptedToken) {
            return $this->responseFactory->createResponse(403);
        }
        // @codeCoverageIgnoreEnd

        $kid = $token->headers()->get('kid', null);
        $signingKey = null;

        foreach ($this->signingKeyRepository->getActiveKeys() as $key) {
            if ($kid === null || $key->getIdentifier() === $kid) {
                $signingKey = $key;
                break;
            }
        }

        if ($signingKey === null) {
            return $this->responseFactory->createResponse(403);
        }

        // No time-based constraint: an id_token usually expires within
        // minutes, while logout happens whenever the user clicks it.
        // RP-Initiated Logout 1.0 §2: "The OP SHOULD accept ID Tokens when
        // the RP identified by the ID Token's aud claim and/or sid claim has
        // a current session or had a recent session at the OP, even when the
        // exp time has passed." Signature and issuer still prove the hint was
        // issued by this OP.
        $validator = new Validator();

        try {
            // The signer comes from the key, not the token's `alg` header:
            // SignedWith also rejects a token whose `alg` differs from it.
            $validator->assert($token, new SignedWith(
                SigningAlgorithm::fromKey($signingKey)->signer(),
                InMemory::plainText($signingKey->getPublicKeyContents())
            ));
            $validator->assert($token, new IssuedBy($this->issuer));
        } catch (RequiredConstraintsViolated) {
            return $this->responseFactory->createResponse(403);
        }

        if ($this->maxHintAge !== null) {
            $issuedAt = $token->claims()->get('iat');

            if (! $issuedAt instanceof DateTimeImmutable
                || $issuedAt->add($this->maxHintAge) < SystemClock::fromUTC()->now()
            ) {
                return $this->responseFactory->createResponse(403);
            }
        }

        $audience = $token->claims()->get('aud', []);
        $clientId = $audience[0] ?? null;

        $client = $clientId !== null ? $this->clientRepository->getClientEntity((string) $clientId) : null;

        if (! $client instanceof ClaimsAwareClientEntityInterface) {
            return $this->responseFactory->createResponse(400);
        }

        if ($this->sessionHandler !== null) {
            $request = $request
                ->withAttribute(self::ATTRIBUTE_ID_TOKEN_HINT, $token)
                ->withAttribute(self::ATTRIBUTE_CLIENT_ID, $client->getIdentifier());

            $subject = $token->claims()->get('sub');
            if (is_string($subject) && $subject !== '') {
                $request = $request->withAttribute(self::ATTRIBUTE_SUBJECT, $subject);
            }

            $this->sessionHandler->terminate($request);
        }

        if (! is_string($postLogoutRedirectUri) || ! in_array($postLogoutRedirectUri, $client->getPostLogoutRedirectUris(), true)) {
            return $this->responseFactory->createResponse(200);
        }

        $location = $postLogoutRedirectUri;

        if (is_string($state) && $state !== '') {
            $location .= (str_contains($location, '?') ? '&' : '?') . 'state=' . rawurlencode($state);
        }

        return $this->responseFactory->createResponse(302)->withHeader('Location', $location);
    }
}
