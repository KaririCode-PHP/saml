<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core;

use DateTimeImmutable;
use DateTimeZone;
use KaririCode\Saml\Exception\MessageRejectedException;

// ── Core: Instant ────────────────────────────────────────────────────
// Reads and writes SAML time values, which are UTC xs:dateTime.
// ─────────────────────────────────────────────────────────────────────

/**
 * SAML core §1.3.3 asks every time value to be an xs:dateTime in UTC with
 * the "Z" designator; anything else is refused rather than guessed. A
 * fraction of a second is accepted and dropped, which only moves a bound
 * earlier by less than a second.
 *
 * Preconditions: none.
 *
 * Thread-safety: stateless.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $notOnOrAfter = Instant::parse('2026-12-17T10:05:00Z', 'NotOnOrAfter');
 *
 * References: SAML core §1.3.3; XML Schema Part 2 §3.2.7.
 *
 * @internal
 */
final readonly class Instant
{
    private const string FORMAT = 'Y-m-d\TH:i:s';

    public static function parse(string $value, string $attribute): DateTimeImmutable
    {
        if (preg_match('/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z\z/', $value) !== 1) {
            throw MessageRejectedException::invalidTimestamp($attribute, $value);
        }

        $seconds = substr($value, 0, 19);
        $instant = DateTimeImmutable::createFromFormat(format: '!' . self::FORMAT, datetime: $seconds, timezone: new DateTimeZone('UTC'));

        if ($instant === false || $instant->format(self::FORMAT) !== $seconds) {
            throw MessageRejectedException::invalidTimestamp($attribute, $value);
        }

        return $instant;
    }

    public static function format(DateTimeImmutable $instant): string
    {
        return $instant->setTimezone(new DateTimeZone('UTC'))->format(self::FORMAT) . 'Z';
    }
}
