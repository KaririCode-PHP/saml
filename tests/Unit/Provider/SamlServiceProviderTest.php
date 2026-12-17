<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Unit\Provider;

use KaririCode\Contract\DI\BindableContainer;
use KaririCode\Saml\Core\InMemoryReplayCache;
use KaririCode\Saml\Core\Metadata\MetadataReader;
use KaririCode\Saml\Core\ServiceProvider;
use KaririCode\Saml\Provider\SamlServiceProvider;
use KaririCode\Saml\Tests\Support\FixedClock;
use KaririCode\Saml\Tests\Support\Idp;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(SamlServiceProvider::class)]
final class SamlServiceProviderTest extends TestCase
{
    #[Test]
    public function theServiceProviderAndTheMetadataReaderAreBound(): void
    {
        $container = new class implements BindableContainer {
            /** @var array<string, mixed> */
            public array $instances = [];

            #[\Override]
            public function get(string $id): mixed
            {
                return $this->instances[$id] ?? null;
            }

            #[\Override]
            public function has(string $id): bool
            {
                return isset($this->instances[$id]);
            }

            #[\Override]
            public function bind(string $abstract, callable|string|null $concrete, bool $singleton = false): void {}

            #[\Override]
            public function instance(string $abstract, mixed $value): void
            {
                $this->instances[$abstract] = $value;
            }
        };
        $clock = new FixedClock();
        $provider = new SamlServiceProvider(Idp::sp(), Idp::settings(), new InMemoryReplayCache($clock), $clock);

        $provider->register($container);
        $provider->boot();

        self::assertSame([ServiceProvider::class, MetadataReader::class], array_keys($container->instances));
        $sp = $container->get(ServiceProvider::class);
        self::assertInstanceOf(ServiceProvider::class, $sp);
        self::assertInstanceOf(MetadataReader::class, $container->get(MetadataReader::class));
        self::assertSame('2026-12-17T10:00:00+00:00', $sp->login()->pending?->issuedAt->format(DATE_ATOM), 'the clock given is used');
    }
}
