<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: DigestMismatchException ───────────────────────────────
// A signed element that changed after it was signed.
// ─────────────────────────────────────────────────────────────────────

/**
 * A signed element that changed after it was signed.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4822 (SamlCode::DigestMismatch).
 * Its private constructor fixes the code; each named constructor states
 * one rule. It implements SignatureRejectedException, so a catch of that
 * name takes it with the other failures of its block.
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
 * use KaririCode\Saml\Exception\DigestMismatchException;
 * use KaririCode\Saml\Exception\SamlCode;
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
 * // the identity provider signed another digest than the one of the response
 * $xml = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"'
 *     . ' xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Version="2.0"'
 *     . ' ID="_r1" IssueInstant="2026-12-28T10:00:00Z">'
 *     . '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo>'
 *     . '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
 *     . '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
 *     . '<ds:Reference URI="#_r1"><ds:Transforms>'
 *     . '<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>'
 *     . '<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>'
 *     . '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
 *     . '<ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo>'
 *     . '<ds:SignatureValue>VALUE</ds:SignatureValue></ds:Signature>'
 *     . '</samlp:Response>';
 * $document = new DOMDocument();
 * $document->loadXML($xml);
 * $signedInfo = $document->getElementsByTagName('SignedInfo')->item(0);
 * openssl_sign($signedInfo->C14N(true), $value, $key, OPENSSL_ALGO_SHA256);
 * $xml = str_replace('VALUE', base64_encode($value), $xml);
 * try {
 *     $sp->acceptLogin(base64_encode($xml));
 * } catch (DigestMismatchException $refused) {
 *     assert($refused->errorCode === SamlCode::DigestMismatch);
 * }
 * assert(isset($refused));
 * ```
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://www.w3.org/TR/xmldsig-core1/
 *
 * @api
 */
final class DigestMismatchException extends UnauthenticatedException implements SignatureRejectedException
{
    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::DigestMismatch, message: $message);
    }

    public static function changedAfterSigning(): self
    {
        return new self('The signed element changed after it was signed: its digest does not match.');
    }
}
