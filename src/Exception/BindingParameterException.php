<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\ProtocolException;

// ── Exception: BindingParameterException ─────────────────────────────
// A parameter of the HTTP-Redirect or HTTP-POST binding that is
// missing, repeated, or a RelayState that does not match the pending
// request.
// ─────────────────────────────────────────────────────────────────────

/**
 * A parameter of the HTTP-Redirect or HTTP-POST binding that is missing,
 * repeated, or a RelayState that does not match the pending request.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Protocol, code 4808 (SamlCode::BindingParameter). Its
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
 * use KaririCode\Saml\Exception\BindingParameterException;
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
 *     $sp->acceptLogoutRequest('RelayState=rs-1');
 * } catch (BindingParameterException $refused) {
 *     assert($refused->parameter === 'SAMLRequest');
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
final class BindingParameterException extends ProtocolException implements MessageRejectedException
{
    /** The parameter of the binding. */
    public private(set) string $parameter = '';

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::BindingParameter, message: $message);
    }

    public static function missing(string $parameter): self
    {
        $failure = new self('The parameter ' . self::quote($parameter) . ' is missing.');
        $failure->parameter = $parameter;

        return $failure;
    }

    public static function repeated(string $parameter): self
    {
        $failure = new self('The parameter ' . self::quote($parameter) . ' is given more than once.');
        $failure->parameter = $parameter;

        return $failure;
    }

    public static function relayStateMismatch(): self
    {
        $failure = new self('The parameter "RelayState" does not match the pending request.');
        $failure->parameter = 'RelayState';

        return $failure;
    }
}
