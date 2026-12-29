<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Unit\Core;

use DateTimeImmutable;
use KaririCode\Saml\Core\Ids;
use KaririCode\Saml\Core\InMemoryReplayCache;
use KaririCode\Saml\Core\Quietly;
use KaririCode\Saml\Core\SystemClock;
use KaririCode\Saml\Tests\Support\FixedClock;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(Ids::class)]
#[CoversClass(InMemoryReplayCache::class)]
#[CoversClass(SystemClock::class)]
#[CoversClass(Quietly::class)]
final class SupportTest extends TestCase
{
    #[Test]
    public function anIdIsAnNcNameOf160RandomBits(): void
    {
        $ids = array_map(static fn(): string => Ids::generate(), range(1, 50));

        self::assertCount(50, array_unique($ids));

        foreach ($ids as $id) {
            self::assertMatchesRegularExpression('/\A_[0-9a-f]{40}\z/', $id);
        }
    }

    #[Test]
    #[Group('fail-closed')]
    public function theReplayCacheRefusesAnIdUntilItExpires(): void
    {
        $clock = new FixedClock();
        $cache = new InMemoryReplayCache($clock);
        $until = $clock->now()->modify('+60 seconds');

        self::assertTrue($cache->consume('_a', $until));
        self::assertFalse($cache->consume('_a', $until));
        self::assertTrue($cache->consume('_b', $clock->now()));
        $clock->advance(59);
        self::assertFalse($cache->consume('_a', $until));
        self::assertTrue($cache->consume('_b', $until), 'an ID is forgotten once its time is up');
        $clock->advance(1);
        self::assertTrue($cache->consume('_a', $until));
    }

    #[Test]
    public function theSystemClockIsUtc(): void
    {
        $before = new DateTimeImmutable();
        $now = (new SystemClock())->now();

        self::assertSame('UTC', $now->getTimezone()->getName());
        self::assertGreaterThanOrEqual($before->getTimestamp(), $now->getTimestamp());
        self::assertLessThan($before->getTimestamp() + 5, $now->getTimestamp());
    }

    #[Test]
    public function aWarningInsideIsSwallowedAndTheHandlerRestored(): void
    {
        $handler = static fn(): bool => false;
        set_error_handler($handler);

        try {
            error_clear_last();
            self::assertFalse(Quietly::run(static fn(): mixed => gzinflate('not deflate')));
            self::assertNull(error_get_last(), 'the warning is handled, not passed on');
            self::assertSame(7, Quietly::run(static fn(): int => 7));
            self::assertSame($handler, set_error_handler(null));
        } finally {
            restore_error_handler();
            restore_error_handler();
        }
    }
}
