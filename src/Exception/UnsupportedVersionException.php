<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\ProtocolException;

// ── Exception: UnsupportedVersionException ───────────────────────────
// A message of another Version than 2.0.
// ─────────────────────────────────────────────────────────────────────

/**
 * A message of another Version than 2.0.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Protocol, code 4810 (SamlCode::UnsupportedVersion). Its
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
 * use KaririCode\Saml\Exception\UnsupportedVersionException;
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
 *     . ' ID="_r1" Version="1.1"/>';
 *
 * try {
 *     $sp->acceptLogin(base64_encode($xml));
 * } catch (UnsupportedVersionException $refused) {
 *     assert($refused->version === '1.1');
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
final class UnsupportedVersionException extends ProtocolException implements MessageRejectedException
{
    /** The message that carries the Version. */
    public private(set) string $element = '';

    /** The Version the message declares. */
    public private(set) string $version = '';

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::UnsupportedVersion, message: $message);
    }

    public static function notSaml20(string $element, string $version): self
    {
        $failure = new self(self::quote($element) . ' has a Version other than "2.0"; only SAML 2.0 is read.');
        $failure->element = $element;
        $failure->version = $version;

        return $failure;
    }
}
