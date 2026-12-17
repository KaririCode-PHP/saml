<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core\Xml;

use KaririCode\Saml\Exception\SignatureRejectedException;

// ── Core: EcdsaSignature ─────────────────────────────────────────────
// Converts ECDSA signatures between XML Signature and DER forms.
// ─────────────────────────────────────────────────────────────────────

/**
 * XML Signature carries an ECDSA signature as r and s concatenated, each
 * padded to the octet length of the curve order (XML Signature 1.1
 * §6.4.3); OpenSSL reads and writes the DER SEQUENCE of two INTEGERs.
 *
 * Preconditions: toDer() takes an even, non-empty octet string of at most
 * 132 octets (P-521); fromDer() takes what openssl_sign() returned.
 *
 * Thread-safety: stateless.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $der = EcdsaSignature::toDer($rAndS);
 *
 * References: ADR-002; XML Signature 1.1 §6.4.3; RFC 3279 §2.2.3.
 *
 * @internal
 */
final readonly class EcdsaSignature
{
    /** r and s concatenated, as XML Signature carries them, to DER. */
    public static function toDer(string $raw): string
    {
        $length = strlen($raw);

        if ($length === 0 || $length % 2 !== 0 || $length > 132) {
            throw SignatureRejectedException::malformed('the ECDSA signature value has the wrong length');
        }

        $half = intdiv($length, 2);
        $sequence = self::integer(substr($raw, 0, $half)) . self::integer(substr($raw, $half));

        return "\x30" . self::length(strlen($sequence)) . $sequence;
    }

    /** DER to r and s concatenated, each left-padded to the given size. */
    public static function fromDer(string $der, int $size): string
    {
        $offset = 0;
        self::expect(der: $der, offset: $offset, tag: "\x30");
        self::readLength($der, $offset);
        $r = self::readInteger($der, $offset);
        $s = self::readInteger($der, $offset);

        return str_pad($r, $size, "\x00", STR_PAD_LEFT) . str_pad($s, $size, "\x00", STR_PAD_LEFT);
    }

    private static function integer(string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");

        if ($bytes === '' || ord($bytes[0]) > 0x7F) {
            $bytes = "\x00" . $bytes;
        }

        return "\x02" . self::length(strlen($bytes)) . $bytes;
    }

    private static function length(int $length): string
    {
        return $length < 0x80 ? chr($length) : "\x81" . chr($length);
    }

    private static function readInteger(string $der, int &$offset): string
    {
        self::expect(der: $der, offset: $offset, tag: "\x02");
        $length = self::readLength($der, $offset);
        $bytes = substr($der, $offset, $length);
        $offset += $length;

        return ltrim($bytes, "\x00");
    }

    private static function readLength(string $der, int &$offset): int
    {
        $first = ord($der[$offset] ?? "\x00");
        ++$offset;

        if ($first === 0x81) {
            $first = ord($der[$offset] ?? "\x00");
            ++$offset;
        }

        return $first;
    }

    private static function expect(string $der, int &$offset, string $tag): void
    {
        if (($der[$offset] ?? '') !== $tag) {
            throw SignatureRejectedException::malformed('the ECDSA signature is not DER');
        }

        ++$offset;
    }
}
