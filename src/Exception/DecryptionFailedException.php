<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: DecryptionFailedException ─────────────────────────────
// An encrypted assertion that does not decrypt or whose signature does
// not hold; one rule for every cause (ADR-003, ADR-008).
// ─────────────────────────────────────────────────────────────────────

/**
 * An encrypted assertion that does not decrypt, or whose own signature is
 * missing, malformed or does not hold; one rule for every cause, so the
 * failure tells an attacker nothing (ADR-003, ADR-008).
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4827
 * (SamlCode::DecryptionFailed). Its private constructor fixes the code;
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
 * use KaririCode\Saml\Exception\DecryptionFailedException;
 * use KaririCode\Saml\Exception\SamlCode;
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
 * $xenc = 'http://www.w3.org/2001/04/xmlenc';
 * $data = '<xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData>';
 * $xml = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"'
 *     . ' xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Version="2.0"'
 *     . ' ID="_r1" IssueInstant="2026-12-28T10:00:00Z" InResponseTo="_request1">'
 *     . '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>'
 *     . '</samlp:Status>'
 *     . '<saml:EncryptedAssertion xmlns:xenc="' . $xenc . '#"'
 *     . ' xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
 *     . '<xenc:EncryptedData>'
 *     . '<xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/>'
 *     . '<ds:KeyInfo><xenc:EncryptedKey>'
 *     . '<xenc:EncryptionMethod Algorithm="' . $xenc . '#rsa-oaep-mgf1p"/>'
 *     . $data . '</xenc:EncryptedKey></ds:KeyInfo>' . $data . '</xenc:EncryptedData></saml:EncryptedAssertion>'
 *     . '</samlp:Response>';
 * $pending = new PendingRequest('_request1', new DateTimeImmutable());
 * // no decryption credential is configured, so no key opens the assertion
 * try {
 *     $sp->acceptLogin(base64_encode($xml), pending: $pending);
 * } catch (DecryptionFailedException $refused) {
 *     assert($refused->errorCode === SamlCode::DecryptionFailed);
 * }
 * assert(isset($refused));
 * ```
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-003, ADR-006, ADR-007, ADR-008.
 *
 * @see https://www.w3.org/TR/xmlenc-core1/
 *
 * @api
 */
final class DecryptionFailedException extends UnauthenticatedException implements SignatureRejectedException
{
    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::DecryptionFailed, message: $message);
    }

    public static function couldNotDecrypt(): self
    {
        return new self('The encrypted assertion could not be decrypted.');
    }
}
