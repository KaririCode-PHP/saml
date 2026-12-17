<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core;

use OpenSSLAsymmetricKey;

// ── Core: KeyFacts ───────────────────────────────────────────────────
// Reads the type and the strength of an OpenSSL key.
// ─────────────────────────────────────────────────────────────────────

/**
 * Keys are accepted when they are RSA of at least 2048 bits or ECDSA on
 * P-256, P-384 or P-521; for an EC key the octet length of r and s comes
 * with it, which XML Signature needs to encode the signature value.
 *
 * Preconditions: an OpenSSL key.
 *
 * Thread-safety: stateless.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     [$type, $ecSize, $publicPem] = KeyFacts::of($key) ?? throw …;
 *
 * References: ADR-002; NIST SP 800-57 Part 1 Rev. 5 §5.6.1.1.
 *
 * @internal
 */
final readonly class KeyFacts
{
    private const array CURVES = ['prime256v1' => 32, 'secp384r1' => 48, 'secp521r1' => 66];

    /**
     * The key type, the octet length of r and s (0 for RSA) and the public
     * key in PEM; null when the key is too weak or of another kind.
     *
     * @return array{int, int, string}|null
     */
    public static function of(OpenSSLAsymmetricKey $key): ?array
    {
        $details = openssl_pkey_get_details($key);

        if (!is_array($details)) {
            return null; // @codeCoverageIgnore
        }

        $type = self::int(values: $details, key: 'type');
        $pem = self::text(values: $details, key: 'key');
        $size = match ($type) {
            OPENSSL_KEYTYPE_RSA => self::int(values: $details, key: 'bits') >= 2048 ? 0 : null,
            OPENSSL_KEYTYPE_EC => self::curve($details),
            default => null,
        };

        return $type === null || $pem === null || $size === null ? null : [$type, $size, $pem];
    }

    /**
     * The octets of r and of s on an allowed curve, or null.
     *
     * @param array<array-key, mixed> $details
     */
    private static function curve(array $details): ?int
    {
        return isset($details['ec']) && is_array($details['ec']) ? self::CURVES[(string) self::text(values: $details['ec'], key: 'curve_name')] ?? null : null;
    }

    /** @param array<array-key, mixed> $values */
    private static function int(array $values, string $key): ?int
    {
        return isset($values[$key]) && is_int($values[$key]) ? $values[$key] : null;
    }

    /** @param array<array-key, mixed> $values */
    private static function text(array $values, string $key): ?string
    {
        return isset($values[$key]) && is_string($values[$key]) ? $values[$key] : null;
    }
}
