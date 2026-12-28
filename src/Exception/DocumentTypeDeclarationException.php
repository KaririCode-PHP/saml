<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\ProtocolException;

// ── Exception: DocumentTypeDeclarationException ──────────────────────
// A SAML message with a document type declaration or an entity, which
// SAML messages never carry.
// ─────────────────────────────────────────────────────────────────────

/**
 * A SAML message with a document type declaration or an entity, which SAML
 * messages never carry.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Protocol, code 4803
 * (SamlCode::DocumentTypeDeclaration). Its private constructor fixes the
 * code; each named constructor states one rule. It implements
 * MessageRejectedException, so a catch of that name takes it with the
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
 * use KaririCode\Saml\Exception\DocumentTypeDeclarationException;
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
 * $xml = '<!DOCTYPE r [<!ENTITY x "boom">]><r>&x;</r>';
 *
 * try {
 *     $sp->acceptLogin(base64_encode($xml));
 * } catch (DocumentTypeDeclarationException $refused) {
 *     assert($refused->errorCode === SamlCode::DocumentTypeDeclaration);
 * }
 * assert(isset($refused));
 * ```
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html
 *
 * @api
 */
final class DocumentTypeDeclarationException extends ProtocolException implements MessageRejectedException
{
    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::DocumentTypeDeclaration, message: $message);
    }

    public static function declared(): self
    {
        return new self('The SAML message carries a document type declaration; SAML messages never do.');
    }
}
