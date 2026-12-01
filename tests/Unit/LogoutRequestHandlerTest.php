<?php

declare(strict_types=1);

namespace Charithar\OpenIDConnectServer\Tests\Unit;

use Charithar\OpenIDConnectServer\ClaimExtractor;
use Charithar\OpenIDConnectServer\ClaimSets\StandardClaimSets;
use Charithar\OpenIDConnectServer\Context\OidcRequestContext;
use Charithar\OpenIDConnectServer\Logout\LogoutRequestHandler;
use Charithar\OpenIDConnectServer\ResponseTypes\IdTokenResponse;
use Charithar\OpenIDConnectServer\Tests\Fixtures\FixtureAccessToken;
use Charithar\OpenIDConnectServer\Tests\Fixtures\FixtureClient;
use Charithar\OpenIDConnectServer\Tests\Fixtures\FixtureScope;
use Charithar\OpenIDConnectServer\Tests\Fixtures\FixtureSigningKey;
use Charithar\OpenIDConnectServer\Tests\Fixtures\FixtureUser;
use Charithar\OpenIDConnectServer\Tests\Fixtures\InMemoryClientRepository;
use Charithar\OpenIDConnectServer\Tests\Fixtures\InMemorySigningKeyRepository;
use Charithar\OpenIDConnectServer\Tests\Fixtures\InMemoryUserRepository;
use Charithar\OpenIDConnectServer\Tests\Fixtures\SpyLogoutSessionHandler;
use DateInterval;
use DateTimeImmutable;
use Laminas\Diactoros\Response;
use Laminas\Diactoros\ResponseFactory;
use Laminas\Diactoros\ServerRequest;
use Lcobucci\JWT\Encoding\ChainedFormatter;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\Token\Builder;
use Lcobucci\JWT\UnencryptedToken;
use PHPUnit\Framework\TestCase;

final class LogoutRequestHandlerTest extends TestCase
{
    private const ISSUER = 'https://issuer.example.com';

    private function issueIdToken(FixtureSigningKey $signingKey, string $clientId, ?DateInterval $ttl = null): string
    {
        $userRepository = new InMemoryUserRepository();
        $userRepository->add(new FixtureUser('user-1'));

        $idTokenResponse = new IdTokenResponse(
            $userRepository,
            new ClaimExtractor(StandardClaimSets::all()),
            new InMemorySigningKeyRepository($signingKey),
            new OidcRequestContext(),
            self::ISSUER
        );

        $accessToken = new FixtureAccessToken();
        $accessToken->setIdentifier('access-token-1');
        $accessToken->setClient(new FixtureClient($clientId, 'https://client.example.com/callback'));
        $accessToken->setUserIdentifier('user-1');
        $accessToken->setExpiryDateTime((new DateTimeImmutable())->add($ttl ?? new DateInterval('PT1H')));
        $accessToken->addScope(new FixtureScope('openid'));
        // league's access token is always RSA-signed; only the id_token
        // follows $signingKey's algorithm.
        $accessToken->setPrivateKey(new \League\OAuth2\Server\CryptKey((new FixtureSigningKey('access-token-key'))->getPrivateKeyContents(), null, false));

        $idTokenResponse->setAccessToken($accessToken);

        $body = json_decode((string) $idTokenResponse->generateHttpResponse(new Response())->getBody(), true);

        return $body['id_token'];
    }

    /**
     * Hand-built hint, for control over `iat` (IdTokenResponse always stamps
     * the current time). Null $issuedAt omits the claim entirely.
     */
    private function buildIdTokenHint(FixtureSigningKey $signingKey, string $clientId, ?DateTimeImmutable $issuedAt): string
    {
        $builder = (new Builder(new JoseEncoder(), ChainedFormatter::default()))
            ->withHeader('kid', $signingKey->getIdentifier())
            ->issuedBy(self::ISSUER)
            ->permittedFor($clientId)
            ->relatedTo('user-1');

        if ($issuedAt !== null) {
            $builder = $builder->issuedAt($issuedAt);
        }

        return $builder
            ->getToken(new Sha256(), InMemory::plainText($signingKey->getPrivateKeyContents()))
            ->toString();
    }

    /**
     * @return array{LogoutRequestHandler, SpyLogoutSessionHandler}
     */
    private function handlerWithMaxHintAge(FixtureSigningKey $signingKey, ?DateInterval $maxHintAge): array
    {
        $clients = new InMemoryClientRepository();
        $clients->add(new FixtureClient('client-1', 'https://client.example.com/callback', true, ['https://client.example.com/logged-out']));

        $sessionHandler = new SpyLogoutSessionHandler();

        $handler = new LogoutRequestHandler(
            $clients,
            new InMemorySigningKeyRepository($signingKey),
            self::ISSUER,
            new ResponseFactory(),
            $sessionHandler,
            $maxHintAge
        );

        return [$handler, $sessionHandler];
    }

    public function testOldHintIsAcceptedWithoutMaxHintAge(): void
    {
        $signingKey = new FixtureSigningKey('kid-1');
        [$handler, $sessionHandler] = $this->handlerWithMaxHintAge($signingKey, null);

        $response = $handler->handle(new ServerRequest(queryParams: [
            'id_token_hint' => $this->buildIdTokenHint($signingKey, 'client-1', new DateTimeImmutable('-30 days')),
        ]));

        self::assertSame(200, $response->getStatusCode());
        self::assertTrue($sessionHandler->wasTerminated());
    }

    public function testHintWithinMaxHintAgeIsAccepted(): void
    {
        $signingKey = new FixtureSigningKey('kid-1');
        [$handler, $sessionHandler] = $this->handlerWithMaxHintAge($signingKey, new DateInterval('P1D'));

        $response = $handler->handle(new ServerRequest(queryParams: [
            'id_token_hint' => $this->buildIdTokenHint($signingKey, 'client-1', new DateTimeImmutable('-1 hour')),
        ]));

        self::assertSame(200, $response->getStatusCode());
        self::assertTrue($sessionHandler->wasTerminated());
    }

    public function testHintOlderThanMaxHintAgeIsRejected(): void
    {
        $signingKey = new FixtureSigningKey('kid-1');
        [$handler, $sessionHandler] = $this->handlerWithMaxHintAge($signingKey, new DateInterval('P1D'));

        $response = $handler->handle(new ServerRequest(queryParams: [
            'id_token_hint' => $this->buildIdTokenHint($signingKey, 'client-1', new DateTimeImmutable('-2 days')),
        ]));

        self::assertSame(403, $response->getStatusCode());
        self::assertFalse($sessionHandler->wasTerminated());
    }

    public function testHintWithoutIatIsRejectedWhenMaxHintAgeIsSet(): void
    {
        $signingKey = new FixtureSigningKey('kid-1');
        [$handler, $sessionHandler] = $this->handlerWithMaxHintAge($signingKey, new DateInterval('P1D'));

        $response = $handler->handle(new ServerRequest(queryParams: [
            'id_token_hint' => $this->buildIdTokenHint($signingKey, 'client-1', null),
        ]));

        self::assertSame(403, $response->getStatusCode());
        self::assertFalse($sessionHandler->wasTerminated());
    }

    public function testMissingIdTokenHintIsRejected(): void
    {
        $handler = new LogoutRequestHandler(
            new InMemoryClientRepository(),
            new InMemorySigningKeyRepository(new FixtureSigningKey('kid-1')),
            self::ISSUER,
            new ResponseFactory()
        );

        $response = $handler->handle(new ServerRequest());

        self::assertSame(400, $response->getStatusCode());
    }

    public function testMalformedIdTokenHintIsRejected(): void
    {
        $handler = new LogoutRequestHandler(
            new InMemoryClientRepository(),
            new InMemorySigningKeyRepository(new FixtureSigningKey('kid-1')),
            self::ISSUER,
            new ResponseFactory()
        );

        $request = new ServerRequest(queryParams: ['id_token_hint' => 'not-a-jwt']);

        $response = $handler->handle($request);

        self::assertSame(403, $response->getStatusCode());
    }

    public function testUnknownKidIsRejected(): void
    {
        $signingKeyUsedToSign = new FixtureSigningKey('kid-signed-with', 1);
        $idToken = $this->issueIdToken($signingKeyUsedToSign, 'client-1');

        // The handler's own key repository doesn't know this kid at all.
        $handler = new LogoutRequestHandler(
            new InMemoryClientRepository(),
            new InMemorySigningKeyRepository(new FixtureSigningKey('some-other-kid', 2)),
            self::ISSUER,
            new ResponseFactory()
        );

        $response = $handler->handle(new ServerRequest(queryParams: ['id_token_hint' => $idToken]));

        self::assertSame(403, $response->getStatusCode());
    }

    public function testWrongIssuerIsRejected(): void
    {
        $signingKey = new FixtureSigningKey('kid-1');

        $userRepository = new InMemoryUserRepository();
        $userRepository->add(new FixtureUser('user-1'));

        $idTokenResponse = new IdTokenResponse(
            $userRepository,
            new ClaimExtractor(StandardClaimSets::all()),
            new InMemorySigningKeyRepository($signingKey),
            new OidcRequestContext(),
            'https://a-different-issuer.example.com'
        );

        $accessToken = new FixtureAccessToken();
        $accessToken->setIdentifier('access-token-1');
        $accessToken->setClient(new FixtureClient('client-1', 'https://client.example.com/callback'));
        $accessToken->setUserIdentifier('user-1');
        $accessToken->setExpiryDateTime((new DateTimeImmutable())->add(new DateInterval('PT1H')));
        $accessToken->addScope(new FixtureScope('openid'));
        // league's access token is always RSA-signed; only the id_token
        // follows $signingKey's algorithm.
        $accessToken->setPrivateKey(new \League\OAuth2\Server\CryptKey((new FixtureSigningKey('access-token-key'))->getPrivateKeyContents(), null, false));
        $idTokenResponse->setAccessToken($accessToken);

        $idToken = json_decode((string) $idTokenResponse->generateHttpResponse(new Response())->getBody(), true)['id_token'];

        $handler = new LogoutRequestHandler(
            new InMemoryClientRepository(),
            new InMemorySigningKeyRepository($signingKey),
            self::ISSUER,
            new ResponseFactory()
        );

        $response = $handler->handle(new ServerRequest(queryParams: ['id_token_hint' => $idToken]));

        self::assertSame(403, $response->getStatusCode());
    }

    public function testExpiredIdTokenHintIsAccepted(): void
    {
        $signingKey = new FixtureSigningKey('kid-1');
        $idToken = $this->issueIdToken($signingKey, 'client-1', new DateInterval('PT0S'));

        // Ensure it's unambiguously in the past by the time it's validated.
        sleep(1);

        $clients = new InMemoryClientRepository();
        $clients->add(new FixtureClient('client-1', 'https://client.example.com/callback', true, ['https://client.example.com/logged-out']));

        $sessionHandler = new SpyLogoutSessionHandler();

        $handler = new LogoutRequestHandler(
            $clients,
            new InMemorySigningKeyRepository($signingKey),
            self::ISSUER,
            new ResponseFactory(),
            $sessionHandler
        );

        $response = $handler->handle(new ServerRequest(queryParams: [
            'id_token_hint' => $idToken,
            'post_logout_redirect_uri' => 'https://client.example.com/logged-out',
        ]));

        self::assertSame(302, $response->getStatusCode());
        self::assertTrue($sessionHandler->wasTerminated());
    }

    public function testUnknownClientIsRejected(): void
    {
        $signingKey = new FixtureSigningKey('kid-1');
        $idToken = $this->issueIdToken($signingKey, 'client-not-registered');

        $handler = new LogoutRequestHandler(
            new InMemoryClientRepository(),
            new InMemorySigningKeyRepository($signingKey),
            self::ISSUER,
            new ResponseFactory()
        );

        $response = $handler->handle(new ServerRequest(queryParams: ['id_token_hint' => $idToken]));

        self::assertSame(400, $response->getStatusCode());
    }

    public function testUnregisteredPostLogoutRedirectUriStillTerminatesSessionButRespondsOk(): void
    {
        $signingKey = new FixtureSigningKey('kid-1');
        $idToken = $this->issueIdToken($signingKey, 'client-1');

        $clients = new InMemoryClientRepository();
        $clients->add(new FixtureClient('client-1', 'https://client.example.com/callback', true, ['https://client.example.com/logged-out']));

        $sessionHandler = new SpyLogoutSessionHandler();

        $handler = new LogoutRequestHandler(
            $clients,
            new InMemorySigningKeyRepository($signingKey),
            self::ISSUER,
            new ResponseFactory(),
            $sessionHandler
        );

        $response = $handler->handle(new ServerRequest(queryParams: [
            'id_token_hint' => $idToken,
            'post_logout_redirect_uri' => 'https://attacker.example.com/',
        ]));

        self::assertSame(200, $response->getStatusCode());
        self::assertTrue($sessionHandler->wasTerminated());
    }

    public function testRegisteredPostLogoutRedirectUriRedirectsWithState(): void
    {
        $signingKey = new FixtureSigningKey('kid-1');
        $idToken = $this->issueIdToken($signingKey, 'client-1');

        $clients = new InMemoryClientRepository();
        $clients->add(new FixtureClient('client-1', 'https://client.example.com/callback', true, ['https://client.example.com/logged-out']));

        $sessionHandler = new SpyLogoutSessionHandler();

        $handler = new LogoutRequestHandler(
            $clients,
            new InMemorySigningKeyRepository($signingKey),
            self::ISSUER,
            new ResponseFactory(),
            $sessionHandler
        );

        $response = $handler->handle(new ServerRequest(queryParams: [
            'id_token_hint' => $idToken,
            'post_logout_redirect_uri' => 'https://client.example.com/logged-out',
            'state' => 'xyz',
        ]));

        self::assertSame(302, $response->getStatusCode());
        self::assertSame('https://client.example.com/logged-out?state=xyz', $response->getHeaderLine('Location'));
        self::assertTrue($sessionHandler->wasTerminated());
    }

    public function testEs256IdTokenHintIsAccepted(): void
    {
        $signingKey = new FixtureSigningKey('kid-ec', 1, 'ES256');
        $idToken = $this->issueIdToken($signingKey, 'client-1');

        $clients = new InMemoryClientRepository();
        $clients->add(new FixtureClient('client-1', 'https://client.example.com/callback', true, ['https://client.example.com/logged-out']));

        $handler = new LogoutRequestHandler(
            $clients,
            new InMemorySigningKeyRepository($signingKey),
            self::ISSUER,
            new ResponseFactory()
        );

        $response = $handler->handle(new ServerRequest(queryParams: [
            'id_token_hint' => $idToken,
            'post_logout_redirect_uri' => 'https://client.example.com/logged-out',
        ]));

        self::assertSame(302, $response->getStatusCode());
    }

    public function testIdTokenHintSignedWithADifferentAlgorithmThanItsKidIsRejected(): void
    {
        // Same kid, but the active key is now an ES256 one: the RS256 token
        // must not verify, whatever its own `alg` header says.
        $idToken = $this->issueIdToken(new FixtureSigningKey('kid-1'), 'client-1');

        $clients = new InMemoryClientRepository();
        $clients->add(new FixtureClient('client-1', 'https://client.example.com/callback'));

        $handler = new LogoutRequestHandler(
            $clients,
            new InMemorySigningKeyRepository(new FixtureSigningKey('kid-1', 1, 'ES256')),
            self::ISSUER,
            new ResponseFactory()
        );

        $response = $handler->handle(new ServerRequest(queryParams: ['id_token_hint' => $idToken]));

        self::assertSame(403, $response->getStatusCode());
    }

    public function testSessionHandlerReceivesValidatedHintSubjectAndClient(): void
    {
        $signingKey = new FixtureSigningKey('kid-1');
        $idToken = $this->issueIdToken($signingKey, 'client-1');

        $clients = new InMemoryClientRepository();
        $clients->add(new FixtureClient('client-1', 'https://client.example.com/callback'));

        $sessionHandler = new SpyLogoutSessionHandler();

        $handler = new LogoutRequestHandler(
            $clients,
            new InMemorySigningKeyRepository($signingKey),
            self::ISSUER,
            new ResponseFactory(),
            $sessionHandler
        );

        $handler->handle(new ServerRequest(queryParams: ['id_token_hint' => $idToken]));

        $request = $sessionHandler->terminatedWith();
        self::assertNotNull($request);
        self::assertSame('user-1', $request->getAttribute(LogoutRequestHandler::ATTRIBUTE_SUBJECT));
        self::assertSame('client-1', $request->getAttribute(LogoutRequestHandler::ATTRIBUTE_CLIENT_ID));

        $hint = $request->getAttribute(LogoutRequestHandler::ATTRIBUTE_ID_TOKEN_HINT);
        self::assertInstanceOf(UnencryptedToken::class, $hint);
        self::assertSame($idToken, $hint->toString());
    }
}
