<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: InResponseToMismatchException ─────────────────────────
// A response that answers another request than the pending one, or a
// request when none is pending.
// ─────────────────────────────────────────────────────────────────────

/**
 * A response that answers another request than the pending one, or a
 * request when none is pending.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4853
 * (SamlCode::InResponseToMismatch). Its private constructor fixes the
 * code; each named constructor states one rule. It implements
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
 * use KaririCode\Saml\Exception\InResponseToMismatchException;
 * use KaririCode\Saml\ValueObject\Certificate;
 * use KaririCode\Saml\ValueObject\PendingRequest;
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
 *     . ' ID="_r1" IssueInstant="2026-12-28T10:00:00Z" InResponseTo="_older">'
 *     . '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>'
 *     . '</samlp:Status>'
 *     . '</samlp:Response>';
 * $pending = new PendingRequest('_request1', new DateTimeImmutable());
 * try {
 *     $sp->acceptLogin(base64_encode($xml), pending: $pending);
 * } catch (InResponseToMismatchException $refused) {
 *     assert($refused->expected === '_request1' && $refused->found === '_older');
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
final class InResponseToMismatchException extends UnauthenticatedException implements LoginRejectedException
{
    /** The ID of the pending request. */
    public private(set) ?string $expected = null;

    /** The InResponseTo the message carries. */
    public private(set) ?string $found = null;

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::InResponseToMismatch, message: $message);
    }

    public static function answersNoRequest(string $expected): self
    {
        $failure = new self('The message answers no request, and a request is pending.');
        $failure->expected = $expected;

        return $failure;
    }

    public static function answersAnotherRequest(string $expected, string $found): self
    {
        $failure = new self('The message answers another request than the pending one.');
        $failure->expected = $expected;
        $failure->found = $found;

        return $failure;
    }

    public static function noPendingRequest(string $found): self
    {
        $failure = new self('The response answers a request, and no request is pending.');
        $failure->found = $found;

        return $failure;
    }
}
