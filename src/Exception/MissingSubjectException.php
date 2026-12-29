<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: MissingSubjectException ───────────────────────────────
// An assertion or a logout request without a subject the service
// provider can read.
// ─────────────────────────────────────────────────────────────────────

/**
 * An assertion or a logout request without a subject the service provider
 * can read.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4863 (SamlCode::MissingSubject).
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
 * use KaririCode\Saml\Enum\SignatureAlgorithm;
 * use KaririCode\Saml\Exception\MissingSubjectException;
 * use KaririCode\Saml\Exception\SamlCode;
 * use KaririCode\Saml\ValueObject\Certificate;
 * use KaririCode\Saml\ValueObject\Credential;
 * use KaririCode\Saml\ValueObject\PrivateKey;
 *
 * $key = openssl_pkey_new(['private_key_bits' => 2048]);
 * $csr = openssl_csr_new(['commonName' => 'idp.example'], $key);
 * openssl_x509_export(openssl_csr_sign($csr, null, $key, 365), $pem);
 * openssl_pkey_export($key, $keyPem);
 * $own = new Credential(PrivateKey::fromPem($keyPem), Certificate::fromPem($pem));
 * $sp = new ServiceProvider(
 *     new ServiceProviderSettings('https://sp.example/saml', 'https://sp.example/acs',
 *         'https://sp.example/slo', signingCredential: $own),
 *     // one key pair stands for both parties here
 *     new IdentityProviderSettings(
 *         'https://idp.example', 'https://idp.example/sso', [$own->certificate]),
 *     new InMemoryReplayCache(new SystemClock()),
 * );
 * $xml = '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"'
 *     . ' xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_l1" Version="2.0"'
 *     . ' IssueInstant="2026-12-28T10:00:00Z" Destination="https://sp.example/slo">'
 *     . '<saml:Issuer>https://idp.example</saml:Issuer></samlp:LogoutRequest>';
 * $query = 'SAMLRequest=' . rawurlencode(base64_encode(gzdeflate($xml)))
 *     . '&SigAlg=' . rawurlencode(SignatureAlgorithm::RsaSha256->value);
 * $signature = $own->privateKey->sign($query, SignatureAlgorithm::RsaSha256);
 * $query .= '&Signature=' . rawurlencode(base64_encode($signature));
 *
 * try {
 *     $sp->acceptLogoutRequest($query);
 * } catch (MissingSubjectException $refused) {
 *     assert($refused->errorCode === SamlCode::MissingSubject);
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
final class MissingSubjectException extends UnauthenticatedException implements LoginRejectedException
{
    /** The identifier the subject carries instead of saml:NameID, for otherIdentifier(). */
    public private(set) ?string $element = null;

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::MissingSubject, message: $message);
    }

    public static function otherIdentifier(string $element): self
    {
        $failure = new self('The assertion names no subject: ' . self::quote($element) . ' is not read, only "saml:NameID".');
        $failure->element = $element;

        return $failure;
    }

    public static function noNameId(): self
    {
        return new self('The assertion names no subject: saml:Subject holds no saml:NameID.');
    }

    public static function emptyNameId(): self
    {
        return new self('The assertion names no subject: saml:NameID is empty.');
    }

    public static function logoutWithoutNameId(): self
    {
        return new self('The logout request names no subject: it holds no saml:NameID.');
    }
}
