<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\ProtocolException;

// ── Exception: InvalidTimestampException ─────────────────────────────
// A time attribute that is not a dateTime in UTC, or that names a date
// that does not exist.
// ─────────────────────────────────────────────────────────────────────

/**
 * A time attribute that is not a dateTime in UTC, or that names a date
 * that does not exist.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Protocol, code 4811 (SamlCode::InvalidTimestamp). Its
 * private constructor fixes the code; each named constructor states one
 * rule. It implements MessageRejectedException, so a catch of that name
 * takes it with the other failures of its block.
 *
 * Preconditions: built only by its named constructors; a message names
 * the rule and the names SAML gives elements, attributes and settings,
 * never a URL, an entity ID, an ID or a value the message gave: what
 * varies is typed data on the failure (E-047).
 *
 * Thread-safety: an exception is not shared.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\Configuration\IdentityProviderSettings;
 * use KaririCode\Saml\Configuration\ServiceProviderSettings;
 * use KaririCode\Saml\Core\InMemoryReplayCache;
 * use KaririCode\Saml\Core\ServiceProvider;
 * use KaririCode\Saml\Core\SystemClock;
 * use KaririCode\Saml\Exception\InvalidTimestampException;
 * use KaririCode\Saml\ValueObject\Certificate;
 *
 * $key = openssl_pkey_new(['private_key_bits' => 2048]);
 * $csr = openssl_csr_new(['commonName' => 'idp.example'], $key);
 * openssl_x509_export(openssl_csr_sign($csr, null, $key, 365), $pem);
 * $sp = new ServiceProvider(
 *     new ServiceProviderSettings('https://sp.example/saml', 'https://sp.example/acs'),
 *     new IdentityProviderSettings('https://idp.example', 'https://idp.example/sso', [
 *         Certificate::fromPem($pem),
 *     ]),
 *     new InMemoryReplayCache(new SystemClock()),
 * );
 * $xml = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"'
 *     . ' xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Version="2.0"'
 *     . ' ID="_r1" IssueInstant="2026-12-28T10:00:00-03:00">'
 *     . '</samlp:Response>';
 * try {
 *     $sp->acceptLogin(base64_encode($xml));
 * } catch (InvalidTimestampException $refused) {
 *     assert($refused->attribute === 'IssueInstant');
 *     assert($refused->value === '2026-12-28T10:00:00-03:00');
 * }
 * assert(isset($refused));
 * ```
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
 *
 * @api
 */
final class InvalidTimestampException extends ProtocolException implements MessageRejectedException
{
    /** The time attribute. */
    public private(set) string $attribute = '';

    /** The value the message gave. */
    public private(set) string $value = '';

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::InvalidTimestamp, message: $message);
    }

    public static function notUtcDateTime(string $attribute, string $value): self
    {
        $failure = new self(self::quote($attribute) . ' is not a dateTime in UTC.');
        $failure->attribute = $attribute;
        $failure->value = $value;

        return $failure;
    }

    public static function noSuchDate(string $attribute, string $value): self
    {
        $failure = new self(self::quote($attribute) . ' names a date that does not exist.');
        $failure->attribute = $attribute;
        $failure->value = $value;

        return $failure;
    }
}
