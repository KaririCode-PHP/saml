<?php

declare(strict_types=1);

namespace KaririCode\Saml\Configuration;

use KaririCode\Saml\Core\Url;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\Exception\SamlConfigurationException;
use KaririCode\Saml\ValueObject\Credential;

// ── Configuration: ServiceProviderSettings ───────────────────────────
// Who the service provider is and where it receives messages.
// ─────────────────────────────────────────────────────────────────────

/**
 * The entity ID the identity provider knows the service provider by, the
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
 *     $sp = new ServiceProviderSettings(
 *         entityId: 'https://sp.example/saml',
 *         assertionConsumerServiceUrl: 'https://sp.example/saml/acs',
 *     );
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
        if (preg_match('/\A.{1,1024}\z/su', $entityId) !== 1 || trim($entityId) !== $entityId) {
            throw SamlConfigurationException::invalidSetting('entityId', 'must hold 1 to 1024 characters, without surrounding spaces');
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
            throw SamlConfigurationException::invalidSetting('signingCredential', 'is required to sign requests and logout messages');
        }

        if ($this->signingCredential !== null && !$this->signingCredential->privateKey->supports($this->requestSignatureAlgorithm)) {
            throw SamlConfigurationException::invalidSetting('requestSignatureAlgorithm', 'must match the type of the signing key');
        }

        if (!array_is_list($this->decryptionCredentials) || array_filter($this->decryptionCredentials, static fn(mixed $credential): bool => !$credential instanceof Credential) !== []) {
            throw SamlConfigurationException::invalidSetting('decryptionCredentials', 'must be a list of Credential');
        }

        if ($this->security->wantAssertionsEncrypted && $this->decryptionCredentials === []) {
            throw SamlConfigurationException::invalidSetting('decryptionCredentials', 'must hold at least one credential when assertions must be encrypted');
        }
    }
}
