<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\ProtocolException;

// ── Exception: UnexpectedElementException ────────────────────────────
// An element where SAML names another, a child counted wrong, or an
// element where text belongs.
// ─────────────────────────────────────────────────────────────────────

/**
 * An element where SAML names another, a child counted wrong, or an
 * element where text belongs.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Protocol, code 4805 (SamlCode::UnexpectedElement). Its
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
 * use KaririCode\Saml\Exception\UnexpectedElementException;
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
 * $xml = '<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>';
 *
 * try {
 *     $sp->acceptLogin(base64_encode($xml));
 * } catch (UnexpectedElementException $refused) {
 *     assert($refused->element === 'samlp:Response');
 *     assert($refused->found === 'samlp:AuthnRequest');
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
final class UnexpectedElementException extends ProtocolException implements MessageRejectedException
{
    /** The element SAML names: the one counted, the message expected or the one that must hold text. */
    public private(set) string $element = '';

    /** The element that must contain exactly one, for notExactlyOne(). */
    public private(set) ?string $parent = null;

    /** The element the message carried instead, as it names it; empty when it carried none. */
    public private(set) ?string $found = null;

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::UnexpectedElement, message: $message);
    }

    public static function notExactlyOne(string $element, string $parent): self
    {
        $failure = new self(self::quote($parent) . ' must contain exactly one ' . self::quote($element) . '.');
        $failure->element = $element;
        $failure->parent = $parent;

        return $failure;
    }

    public static function notTheMessage(string $element, string $found): self
    {
        $failure = new self('The SAML message must be ' . self::quote($element) . ', and it is another element.');
        $failure->element = $element;
        $failure->found = $found;

        return $failure;
    }

    public static function textExpected(string $element, string $found): self
    {
        $failure = new self(self::quote($element) . ' must hold text, and it holds an element.');
        $failure->element = $element;
        $failure->found = $found;

        return $failure;
    }
}
