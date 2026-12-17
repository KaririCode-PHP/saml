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

        if (!is_array($details) || !isset($details['type'], $details['key']) || !is_int($details['type']) || !is_string($details['key'])) {
            return null; // @codeCoverageIgnore
        }

        if ($details['type'] === OPENSSL_KEYTYPE_RSA) {
            return isset($details['bits']) && is_int($details['bits']) && $details['bits'] >= 2048 ? [OPENSSL_KEYTYPE_RSA, 0, $details['key']] : null;
        }

        $ec = isset($details['ec']) && is_array($details['ec']) ? $details['ec'] : [];
        $curve = isset($ec['curve_name']) && is_string($ec['curve_name']) ? $ec['curve_name'] : '';

        return $details['type'] === OPENSSL_KEYTYPE_EC && isset(self::CURVES[$curve]) ? [OPENSSL_KEYTYPE_EC, self::CURVES[$curve], $details['key']] : null;
    }
}
