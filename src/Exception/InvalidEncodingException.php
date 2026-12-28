<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\ProtocolException;

// ── Exception: InvalidEncodingException ──────────────────────────────
// A binding parameter or a cipher value that is not valid base64, or a
// DEFLATE stream that does not inflate.
// ─────────────────────────────────────────────────────────────────────

/**
 * A binding parameter or a cipher value that is not valid base64, or a
 * DEFLATE stream that does not inflate.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Protocol, code 4807 (SamlCode::InvalidEncoding). Its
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
 * use KaririCode\Saml\Exception\InvalidEncodingException;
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
 *
 * try {
 *     $sp->acceptLogin('*** not base64 ***');
 * } catch (InvalidEncodingException $refused) {
 *     assert($refused->field === 'SAMLResponse');
 * }
 * assert(isset($refused));
 * ```
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf
 *
 * @api
 */
final class InvalidEncodingException extends ProtocolException implements MessageRejectedException
{
    /** The parameter or the element whose encoding is broken. */
    public private(set) string $field = '';

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::InvalidEncoding, message: $message);
    }

    public static function of(string $field): self
    {
        $failure = new self('The ' . self::quote($field) . ' is not valid in its encoding.');
        $failure->field = $field;

        return $failure;
    }
}
