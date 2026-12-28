<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core\Metadata;

use DOMElement;
use KaririCode\Saml\Configuration\IdentityProviderSettings;
use KaririCode\Saml\Core\Xml\Xml;
use KaririCode\Saml\Core\Xml\XmlLoader;
use KaririCode\Saml\Enum\Binding;
use KaririCode\Saml\Exception\InvalidMetadataException;
use KaririCode\Saml\Exception\SamlConfigurationException;
use KaririCode\Saml\Exception\SamlException;
use KaririCode\Saml\ValueObject\Certificate;

// ── Core: MetadataReader ─────────────────────────────────────────────
// Builds the identity provider's settings from its SAML metadata.
// ─────────────────────────────────────────────────────────────────────

/**
 * Turns the metadata a company sends into the settings of its identity
 * provider. Reads one md:EntityDescriptor, alone or inside md:EntitiesDescriptor,
 * and from its md:IDPSSODescriptor for SAML 2.0: the single sign-on
 * service (HTTP-Redirect preferred, then HTTP-POST), the single logout
 * service over HTTP-Redirect, WantAuthnRequestsSigned, and every
 * certificate of a md:KeyDescriptor for signing (use="signing" or no
 * use). The metadata is configuration: load it from a channel you trust,
 * since its signature is not checked here (ADR-001). It is parsed with the
 * same restrictions as a message, with its own size limit.
 *
 * Preconditions: the metadata XML; the entity ID to pick when the
 * document describes several entities.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\Core\Metadata\MetadataReader;
 * use KaririCode\Saml\Enum\Binding;
 *
 * $key = openssl_pkey_new(['private_key_bits' => 2048]);
 * $csr = openssl_csr_new(['commonName' => 'idp.example'], $key);
 * openssl_x509_export(openssl_csr_sign($csr, null, $key, 365), $pem);
 * $base64 = preg_replace('/-----[^-]+-----|\s+/', '', $pem);
 * $xml = '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"'
 *     . ' xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example">'
 *     . '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
 *     . '<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>' . $base64
 *     . '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
 *     . '<md:SingleSignOnService Location="https://idp.example/sso"'
 *     . ' Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"/>'
 *     . '</md:IDPSSODescriptor></md:EntityDescriptor>';
 *
 * $idp = (new MetadataReader())->identityProvider($xml);
 *
 * assert($idp->singleSignOnBinding === Binding::HttpPost);
 * ```
 *
 * References: ADR-001; SAML metadata §2.3.1, §2.3.2, §2.4.1, §2.4.3,
 * §2.4.1.1.
 *
 * @api
 */
final readonly class MetadataReader
{
    private const string PROTOCOL_SUPPORT = 'urn:oasis:names:tc:SAML:2.0:protocol';

    public function __construct(private int $maxBytes = 10485760) {}

    public function identityProvider(string $xml, ?string $entityId = null): IdentityProviderSettings
    {
        try {
            $root = (new XmlLoader($this->maxBytes))->load($xml)->documentElement;
            $entity = $root === null ? null : self::entity($root, $entityId);
            $descriptor = $entity === null ? null : self::descriptor($entity);

            if ($entity === null || $descriptor === null) {
                throw $entityId === null ? InvalidMetadataException::noIdentityProvider() : InvalidMetadataException::noSuchEntity($entityId);
            }

            return self::settings(entity: $entity, descriptor: $descriptor);
        } catch (SamlConfigurationException $error) {
            throw $error;
        } catch (SamlException $error) {
            throw InvalidMetadataException::unreadable($error);
        }
    }

    private static function settings(DOMElement $entity, DOMElement $descriptor): IdentityProviderSettings
    {
        $redirect = self::location(descriptor: $descriptor, service: 'SingleSignOnService', binding: Binding::HttpRedirect);

        return new IdentityProviderSettings(
            entityId: Xml::attribute($entity, 'entityID'),
            singleSignOnServiceUrl: $redirect ?? self::location(descriptor: $descriptor, service: 'SingleSignOnService', binding: Binding::HttpPost) ?? throw InvalidMetadataException::noSingleSignOn(),
            signingCertificates: self::certificates($descriptor),
            singleSignOnBinding: $redirect === null ? Binding::HttpPost : Binding::HttpRedirect,
            singleLogoutServiceUrl: self::location(descriptor: $descriptor, service: 'SingleLogoutService', binding: Binding::HttpRedirect),
            singleLogoutResponseUrl: self::location(descriptor: $descriptor, service: 'SingleLogoutService', binding: Binding::HttpRedirect, attribute: 'ResponseLocation'),
            wantAuthnRequestsSigned: in_array(needle: trim($descriptor->getAttribute('WantAuthnRequestsSigned')), haystack: ['true', '1'], strict: true),
        );
    }

    private static function entity(DOMElement $root, ?string $entityId): ?DOMElement
    {
        $candidates = Xml::is(node: $root, namespace: Xml::METADATA, name: 'EntityDescriptor') ? [$root] : (Xml::is(node: $root, namespace: Xml::METADATA, name: 'EntitiesDescriptor') ? Xml::all(parent: $root, namespace: Xml::METADATA, name: 'EntityDescriptor') : []);
        $matching = array_values(array_filter($candidates, static fn(DOMElement $entity): bool => $entityId === null || $entity->getAttribute('entityID') === $entityId));

        if (count($matching) > 1) {
            throw InvalidMetadataException::severalEntities();
        }

        return $matching[0] ?? null;
    }

    private static function descriptor(DOMElement $entity): ?DOMElement
    {
        foreach (Xml::all(parent: $entity, namespace: Xml::METADATA, name: 'IDPSSODescriptor') as $descriptor) {
            if (in_array(needle: self::PROTOCOL_SUPPORT, haystack: preg_split('/\s+/', $descriptor->getAttribute('protocolSupportEnumeration')) ?: [], strict: true)) {
                return $descriptor;
            }
        }

        return null;
    }

    private static function location(DOMElement $descriptor, string $service, Binding $binding, string $attribute = 'Location'): ?string
    {
        foreach (Xml::all(parent: $descriptor, namespace: Xml::METADATA, name: $service) as $endpoint) {
            if ($endpoint->getAttribute('Binding') === $binding->value && $endpoint->hasAttribute($attribute)) {
                return $endpoint->getAttribute($attribute);
            }
        }

        return null;
    }

    /**
     * @return list<Certificate>
     */
    private static function certificates(DOMElement $descriptor): array
    {
        $certificates = [];

        foreach (Xml::all(parent: $descriptor, namespace: Xml::METADATA, name: 'KeyDescriptor') as $key) {
            if (!in_array(needle: $key->getAttribute('use'), haystack: ['', 'signing'], strict: true)) {
                continue;
            }

            foreach (Xml::all(parent: Xml::one(parent: $key, namespace: Xml::DSIG, name: 'KeyInfo'), namespace: Xml::DSIG, name: 'X509Data') as $data) {
                foreach (Xml::all(parent: $data, namespace: Xml::DSIG, name: 'X509Certificate') as $certificate) {
                    $certificates[] = Certificate::fromBase64($certificate->textContent);
                }
            }
        }

        return $certificates === [] ? throw InvalidMetadataException::noSigningCertificate() : $certificates;
    }
}
