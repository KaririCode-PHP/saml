<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: SignatureMissingException ─────────────────────────────
// A message or an assertion that must be signed by the identity
// provider and is not.
// ─────────────────────────────────────────────────────────────────────

/**
 * A message or an assertion that must be signed by the identity provider
 * and is not.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4820
 * (SamlCode::SignatureMissing). Its private constructor fixes the code;
 * each named constructor states one rule. It implements
 * SignatureRejectedException, so a catch of that name takes it with the
 * other failures of its block.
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
 * use KaririCode\Saml\Exception\SignatureMissingException;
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
 *     $sp->acceptLogoutRequest('SAMLRequest=fZA');
 * } catch (SignatureMissingException $refused) {
 *     assert($refused->element === 'SAMLRequest');
 * }
 * assert(isset($refused));
 * ```
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf
 *
 * @api
 */
final class SignatureMissingException extends UnauthenticatedException implements SignatureRejectedException
{
    /** The element or the binding parameter that must be signed. */
    public private(set) string $element = '';

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::SignatureMissing, message: $message);
    }

    public static function on(string $element): self
    {
        $failure = new self(self::quote($element) . ' must be signed by the identity provider.');
        $failure->element = $element;

        return $failure;
    }
}
