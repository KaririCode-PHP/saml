<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: IssuerMismatchException ───────────────────────────────
// A message or an assertion issued by another entity than the identity
// provider, or whose issuer is not of the entity format.
// ─────────────────────────────────────────────────────────────────────

/**
 * A message or an assertion issued by another entity than the identity
 * provider, or whose issuer is not of the entity format.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4851 (SamlCode::IssuerMismatch).
 * Its private constructor fixes the code; each named constructor states
 * one rule. It implements LoginRejectedException, so a catch of that name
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
 * use KaririCode\Saml\Exception\IssuerMismatchException;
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
 *     . ' ID="_r1" IssueInstant="2026-12-28T10:00:00Z">'
 *     . '<saml:Issuer>https://other.example</saml:Issuer>'
 *     . '</samlp:Response>';
 * try {
 *     $sp->acceptLogin(base64_encode($xml));
 * } catch (IssuerMismatchException $refused) {
 *     assert($refused->expected === 'https://idp.example');
 *     assert($refused->found === 'https://other.example');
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
final class IssuerMismatchException extends UnauthenticatedException implements LoginRejectedException
{
    /** The entity ID of the identity provider. */
    public private(set) ?string $expected = null;

    /** The issuer the message names. */
    public private(set) ?string $found = null;

    /** The Format of the issuer, for notAnEntity(). */
    public private(set) ?string $format = null;

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::IssuerMismatch, message: $message);
    }

    public static function notTheIdentityProvider(string $expected, string $found): self
    {
        $failure = new self('The issuer is not the identity provider.');
        $failure->expected = $expected;
        $failure->found = $found;

        return $failure;
    }

    public static function notAnEntity(string $format): self
    {
        $failure = new self('The issuer must be of the entity format.');
        $failure->format = $format;

        return $failure;
    }
}
