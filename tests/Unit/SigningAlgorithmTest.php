<?php

declare(strict_types=1);

namespace Charithar\OpenIDConnectServer\Tests\Unit;

use Charithar\OpenIDConnectServer\Keys\SigningAlgorithm;
use Charithar\OpenIDConnectServer\Tests\Fixtures\FixtureSigningKey;
use Charithar\OpenIDConnectServer\Tests\Fixtures\InMemorySigningKeyRepository;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class SigningAlgorithmTest extends TestCase
{
    public function testValuesSupportedByListsDistinctActiveKeyAlgorithmsInKeyOrder(): void
    {
        $repository = new InMemorySigningKeyRepository(
            new FixtureSigningKey('ec-current', 1, 'ES256'),
            new FixtureSigningKey('rsa-previous', 1),
            new FixtureSigningKey('rsa-older', 2)
        );

        self::assertSame(['ES256', 'RS256'], SigningAlgorithm::valuesSupportedBy($repository));
    }

    public function testValuesSupportedByRejectsAnUnsupportedAlgorithm(): void
    {
        $this->expectException(RuntimeException::class);

        SigningAlgorithm::valuesSupportedBy(new InMemorySigningKeyRepository(new FixtureSigningKey('kid-1', 1, 'HS256')));
    }

    public function testEcCoordinateLengthIsNullForRsa(): void
    {
        self::assertNull(SigningAlgorithm::RS256->ecCoordinateLength());
        self::assertSame(66, SigningAlgorithm::ES512->ecCoordinateLength());
    }
}
