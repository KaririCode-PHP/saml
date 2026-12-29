<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: DestinationMismatchException ──────────────────────────
// A message sent to another destination than the endpoint it arrived
// at, or a signed message without a Destination.
// ─────────────────────────────────────────────────────────────────────

/**
 * A message sent to another destination than the endpoint it arrived at,
 * or a signed message without a Destination.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4852
 * (SamlCode::DestinationMismatch). Its private constructor fixes the code;
 * each named constructor states one rule. It implements
 * LoginRejectedException, so a catch of that name takes it with the other
 * failures of its block.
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
 * use KaririCode\Saml\Exception\DestinationMismatchException;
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
 *     . ' ID="_r1" IssueInstant="2026-12-28T10:00:00Z" Destination="https://other.example/acs">'
 *     . '</samlp:Response>';
 * try {
 *     $sp->acceptLogin(base64_encode($xml));
 * } catch (DestinationMismatchException $refused) {
 *     assert($refused->expected === 'https://sp.example/acs');
 *     assert($refused->found === 'https://other.example/acs');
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
final class DestinationMismatchException extends UnauthenticatedException implements LoginRejectedException
{
    /** The endpoint the message arrived at. */
    public private(set) ?string $expected = null;

    /** The Destination the message names. */
    public private(set) ?string $found = null;

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::DestinationMismatch, message: $message);
    }

    public static function elsewhere(string $expected, string $found): self
    {
        $failure = new self('The message was sent to another destination than the endpoint it arrived at.');
        $failure->expected = $expected;
        $failure->found = $found;

        return $failure;
    }

    public static function missing(): self
    {
        return new self('A signed message must name its Destination (SAML bindings §3.5.5.2).');
    }
}
