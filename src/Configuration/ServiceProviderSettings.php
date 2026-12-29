<?php

declare(strict_types=1);

namespace KaririCode\Saml\Configuration;

use KaririCode\Saml\Core\Url;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\Exception\InvalidSettingException;
use KaririCode\Saml\ValueObject\Credential;

// ── Configuration: ServiceProviderSettings ───────────────────────────
// Who the service provider is and where it receives messages.
// ─────────────────────────────────────────────────────────────────────

/**
 * Describes your application to the identity provider, and what it accepts
 * from it: the entity ID the service provider is known by, the
 * assertion consumer service URL (HTTP-POST), the single logout service
 * URL (HTTP-Redirect), the credential that signs requests, and the
 * credentials encrypted assertions may be addressed to; more than one
 * decryption credential lets keys roll over.
 *
 * Preconditions: an entity ID of 1 to 1024 characters (SAML metadata
 * §2.3.2); absolute http(s) URLs; a signing credential when requests are
 * signed or logout is used; RSA decryption credentials when assertions
 * must be encrypted.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\Configuration\SecurityPolicy;
 * use KaririCode\Saml\Configuration\ServiceProviderSettings;
 *
 * $sp = new ServiceProviderSettings(
 *     entityId: 'https://sp.example/saml',
 *     assertionConsumerServiceUrl: 'https://sp.example/saml/acs',
 *     security: new SecurityPolicy(clockSkew: 60),
 * );
 *
 * assert($sp->security->clockSkew === 60 && $sp->signAuthnRequests === false);
 * ```
 *
 * References: ADR-001; ADR-005; SAML metadata §2.4.4.
 *
 * @api
 */
final readonly class ServiceProviderSettings
{
    /**
     * @param list<Credential> $decryptionCredentials
     */
    public function __construct(
        public string $entityId,
        public string $assertionConsumerServiceUrl,
        public ?string $singleLogoutServiceUrl = null,
        public ?Credential $signingCredential = null,
        public array $decryptionCredentials = [],
        public ?string $nameIdFormat = null,
        public bool $signAuthnRequests = false,
        public SignatureAlgorithm $requestSignatureAlgorithm = SignatureAlgorithm::RsaSha256,
        public SecurityPolicy $security = new SecurityPolicy(),
    ) {
        if (preg_match('/\A[^\x00-\x20\x7F]{1,1024}\z/u', $entityId) !== 1) {
            throw InvalidSettingException::malformedEntityId();
        }

        Url::absolute($assertionConsumerServiceUrl, 'assertionConsumerServiceUrl');

        if ($singleLogoutServiceUrl !== null) {
            Url::absolute($singleLogoutServiceUrl, 'singleLogoutServiceUrl');
        }

        $this->checkCredentials();
    }

    private function checkCredentials(): void
    {
        if (($this->signAuthnRequests || $this->singleLogoutServiceUrl !== null) && $this->signingCredential === null) {
            throw InvalidSettingException::signingCredentialRequired();
        }

        if ($this->signingCredential !== null && !$this->signingCredential->privateKey->supports($this->requestSignatureAlgorithm)) {
            throw InvalidSettingException::requestAlgorithmOfAnotherKey();
        }

        if (!array_is_list($this->decryptionCredentials) || array_filter($this->decryptionCredentials, static fn(mixed $credential): bool => !$credential instanceof Credential) !== []) {
            throw InvalidSettingException::decryptionCredentialsNotCredentials();
        }

        if ($this->security->wantAssertionsEncrypted && $this->decryptionCredentials === []) {
            throw InvalidSettingException::noDecryptionCredential();
        }
    }
}
