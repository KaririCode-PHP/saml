<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\ProtocolException;

// ── Exception: UnexpectedEncodingException ───────────────────────────
// A SAML message that is not UTF-8 markup, or that declares another
// encoding.
// ─────────────────────────────────────────────────────────────────────

/**
 * A SAML message that is not UTF-8 markup, or that declares another
 * encoding.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Protocol, code 4804 (SamlCode::UnexpectedEncoding). Its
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
 * use KaririCode\Saml\Exception\SamlCode;
 * use KaririCode\Saml\Exception\UnexpectedEncodingException;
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
 *     $sp->acceptLogin(base64_encode('plain text, not XML'));
 * } catch (UnexpectedEncodingException $refused) {
 *     assert($refused->errorCode === SamlCode::UnexpectedEncoding);
 * }
 * assert(isset($refused));
 * ```
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://www.w3.org/TR/xml/#charencoding
 *
 * @api
 */
final class UnexpectedEncodingException extends ProtocolException implements MessageRejectedException
{
    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::UnexpectedEncoding, message: $message);
    }

    public static function notUtf8Markup(): self
    {
        return new self('The SAML message must be UTF-8 and start with "<".');
    }

    public static function otherEncodingDeclared(): self
    {
        return new self('The SAML message must declare no encoding other than UTF-8.');
    }
}
