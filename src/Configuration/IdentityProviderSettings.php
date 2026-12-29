<?php

declare(strict_types=1);

namespace KaririCode\Saml\Configuration;

use KaririCode\Saml\Core\Url;
use KaririCode\Saml\Enum\Binding;
use KaririCode\Saml\Exception\InvalidSettingException;
use KaririCode\Saml\ValueObject\Certificate;

// ── Configuration: IdentityProviderSettings ──────────────────────────
// The identity provider the service provider trusts.
// ─────────────────────────────────────────────────────────────────────

/**
 * Describes the identity provider your application trusts: its entity ID,
 * where requests go, and the certificates whose keys alone
 * may sign what it sends: a key named in a message's ds:KeyInfo is never
 * used (ASVS 5.0 V9.1.3). More than one certificate lets the identity
 * provider roll its key over. MetadataReader builds these settings from
 * the identity provider's metadata.
 *
 * Preconditions: a non-empty entity ID; absolute http(s) URLs; at least
 * one signing certificate.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\Configuration\IdentityProviderSettings;
 * use KaririCode\Saml\ValueObject\Certificate;
 *
 * $key = openssl_pkey_new(['private_key_bits' => 2048]);
 * $csr = openssl_csr_new(['commonName' => 'idp.example'], $key);
 * openssl_x509_export(openssl_csr_sign($csr, null, $key, 365), $pem);
 *
 * $idp = new IdentityProviderSettings(
 *     entityId: 'https://idp.example/saml',
 *     singleSignOnServiceUrl: 'https://idp.example/sso',
 *     signingCertificates: [Certificate::fromPem($pem)],
 *     singleLogoutServiceUrl: 'https://idp.example/slo',
 * );
 *
 * assert($idp->logoutResponseUrl() === 'https://idp.example/slo');
 * ```
 *
 * References: ADR-001; ADR-002; SAML metadata §2.4.3.
 *
 * @api
 */
final readonly class IdentityProviderSettings
{
    /**
     * @param list<Certificate> $signingCertificates
     */
    public function __construct(
        public string $entityId,
        public string $singleSignOnServiceUrl,
        public array $signingCertificates,
        public Binding $singleSignOnBinding = Binding::HttpRedirect,
        public ?string $singleLogoutServiceUrl = null,
        public ?string $singleLogoutResponseUrl = null,
        public bool $wantAuthnRequestsSigned = false,
    ) {
        if (preg_match('/\A[^\x00-\x20\x7F]{1,1024}\z/u', $entityId) !== 1) {
            throw InvalidSettingException::malformedEntityId();
        }

        Url::absolute($singleSignOnServiceUrl, 'singleSignOnServiceUrl');

        foreach (['singleLogoutServiceUrl' => $singleLogoutServiceUrl, 'singleLogoutResponseUrl' => $singleLogoutResponseUrl] as $setting => $url) {
            if ($url !== null) {
                Url::absolute($url, $setting);
            }
        }

        if ($signingCertificates === [] || !array_is_list($signingCertificates) || array_filter($signingCertificates, static fn(mixed $certificate): bool => !$certificate instanceof Certificate) !== []) {
            throw InvalidSettingException::noSigningCertificates();
        }
    }

    /** Where a logout response to the identity provider goes: ResponseLocation, else Location. */
    public function logoutResponseUrl(): ?string
    {
        return $this->singleLogoutResponseUrl ?? $this->singleLogoutServiceUrl;
    }
}
