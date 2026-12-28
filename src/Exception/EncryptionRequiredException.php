<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: EncryptionRequiredException ───────────────────────────
// An assertion in the clear when the service provider asks for
// encrypted assertions.
// ─────────────────────────────────────────────────────────────────────

/**
 * An assertion in the clear when the service provider asks for encrypted
 * assertions.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4828
 * (SamlCode::EncryptionRequired). Its private constructor fixes the code;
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
 * use KaririCode\Saml\Configuration\SecurityPolicy;
 * use KaririCode\Saml\Configuration\ServiceProviderSettings;
 * use KaririCode\Saml\Core\InMemoryReplayCache;
 * use KaririCode\Saml\Core\ServiceProvider;
 * use KaririCode\Saml\Core\SystemClock;
 * use KaririCode\Saml\Exception\EncryptionRequiredException;
 * use KaririCode\Saml\Exception\SamlCode;
 * use KaririCode\Saml\ValueObject\Certificate;
 * use KaririCode\Saml\ValueObject\Credential;
 * use KaririCode\Saml\ValueObject\PendingRequest;
 * use KaririCode\Saml\ValueObject\PrivateKey;
 *
 * $key = openssl_pkey_new(['private_key_bits' => 2048]);
 * $csr = openssl_csr_new(['commonName' => 'sp.example'], $key);
 * openssl_x509_export(openssl_csr_sign($csr, null, $key, 365), $pem);
 * openssl_pkey_export($key, $keyPem);
 * $own = new Credential(PrivateKey::fromPem($keyPem), Certificate::fromPem($pem));
 * $sp = new ServiceProvider(
 *     new ServiceProviderSettings('https://sp.example/saml', 'https://sp.example/acs',
 *         decryptionCredentials: [$own], security: new SecurityPolicy(wantAssertionsEncrypted: true)),
 *     // one key pair stands for both parties here
 *     new IdentityProviderSettings(
 *         'https://idp.example', 'https://idp.example/sso', [$own->certificate]),
 *     new InMemoryReplayCache(new SystemClock()),
 * );
 * $xml = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"'
 *     . ' xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Version="2.0"'
 *     . ' ID="_r1" IssueInstant="2026-12-28T10:00:00Z" InResponseTo="_request1">'
 *     . '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>'
 *     . '</samlp:Status>'
 *     . '<saml:Assertion/>'
 *     . '</samlp:Response>';
 * $pending = new PendingRequest('_request1', new DateTimeImmutable());
 * try {
 *     $sp->acceptLogin(base64_encode($xml), pending: $pending);
 * } catch (EncryptionRequiredException $refused) {
 *     assert($refused->errorCode === SamlCode::EncryptionRequired);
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
final class EncryptionRequiredException extends UnauthenticatedException implements SignatureRejectedException
{
    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::EncryptionRequired, message: $message);
    }

    public static function inTheClear(): self
    {
        return new self('The assertion must be encrypted for this service provider.');
    }
}
