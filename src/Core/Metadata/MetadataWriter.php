<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core\Metadata;

use DOMDocument;
use DOMElement;
use KaririCode\Saml\Configuration\ServiceProviderSettings;
use KaririCode\Saml\Core\Xml\Xml;
use KaririCode\Saml\Enum\Binding;
use KaririCode\Saml\Enum\KeyTransport;
use KaririCode\Saml\ValueObject\Certificate;

// ── Core: MetadataWriter ─────────────────────────────────────────────
// Publishes the service provider's settings as SAML metadata.
// ─────────────────────────────────────────────────────────────────────

/**
 * Writes the md:EntityDescriptor an identity provider imports: the entity
 * ID; an md:SPSSODescriptor for SAML 2.0 with AuthnRequestsSigned and
 * WantAssertionsSigned as the settings make them; the signing
 * certificate and every decryption certificate as md:KeyDescriptor, the
 * latter with the ciphers the policy accepts, so the identity provider
 * encrypts with one of them (AES-GCM unless CBC is allowed); the
 * single logout service over HTTP-Redirect; the requested NameID format;
 * the assertion consumer service over HTTP-POST, in the schema order of
 * SAML metadata §2.4.2 and §2.4.4.
 *
 * Preconditions: valid settings.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\Configuration\ServiceProviderSettings;
 * use KaririCode\Saml\Core\Metadata\MetadataWriter;
 *
 * $settings = new ServiceProviderSettings(
 *     'https://sp.example/saml',
 *     'https://sp.example/saml/acs',
 * );
 *
 * $xml = (new MetadataWriter())->serviceProvider($settings);
 *
 * // serve it as application/samlmetadata+xml for the identity provider to import
 * assert(str_contains($xml, 'entityID="https://sp.example/saml"'));
 * assert(str_contains($xml, 'Location="https://sp.example/saml/acs"'));
 * ```
 *
 * References: ADR-001; SAML metadata §2.3.2, §2.4.1.1, §2.4.2, §2.4.4.
 *
 * @api
 */
final readonly class MetadataWriter
{
    private const string PROTOCOL_SUPPORT = 'urn:oasis:names:tc:SAML:2.0:protocol';

    public function serviceProvider(ServiceProviderSettings $sp): string
    {
        $document = new DOMDocument('1.0', 'UTF-8');
        $entity = $document->createElementNS(Xml::METADATA, 'md:EntityDescriptor');
        $document->appendChild($entity);
        $entity->setAttributeNS(namespace: 'http://www.w3.org/2000/xmlns/', qualifiedName: 'xmlns:ds', value: Xml::DSIG);
        $entity->setAttribute('entityID', $sp->entityId);

        $descriptor = Xml::append(parent: $entity, namespace: Xml::METADATA, qualifiedName: 'md:SPSSODescriptor');
        $descriptor->setAttribute('protocolSupportEnumeration', self::PROTOCOL_SUPPORT);
        $descriptor->setAttribute('AuthnRequestsSigned', $sp->signAuthnRequests ? 'true' : 'false');
        $descriptor->setAttribute('WantAssertionsSigned', $sp->security->wantAssertionsSigned ? 'true' : 'false');

        if ($sp->signingCredential !== null) {
            self::key(descriptor: $descriptor, use: 'signing', certificate: $sp->signingCredential->certificate);
        }

        foreach ($sp->decryptionCredentials as $credential) {
            $key = self::key(descriptor: $descriptor, use: 'encryption', certificate: $credential->certificate);

            foreach ([...$sp->security->blockCiphers, KeyTransport::RsaOaepMgf1p] as $method) {
                Xml::append(parent: $key, namespace: Xml::METADATA, qualifiedName: 'md:EncryptionMethod')->setAttribute('Algorithm', $method->value);
            }
        }

        if ($sp->singleLogoutServiceUrl !== null) {
            self::endpoint(descriptor: $descriptor, name: 'md:SingleLogoutService', binding: Binding::HttpRedirect, location: $sp->singleLogoutServiceUrl);
        }

        if ($sp->nameIdFormat !== null) {
            Xml::append(parent: $descriptor, namespace: Xml::METADATA, qualifiedName: 'md:NameIDFormat', text: $sp->nameIdFormat);
        }

        $service = self::endpoint(descriptor: $descriptor, name: 'md:AssertionConsumerService', binding: Binding::HttpPost, location: $sp->assertionConsumerServiceUrl);
        $service->setAttribute('index', '0');
        $service->setAttribute('isDefault', 'true');

        return (string) $document->saveXML();
    }

    private static function key(DOMElement $descriptor, string $use, Certificate $certificate): DOMElement
    {
        $key = Xml::append(parent: $descriptor, namespace: Xml::METADATA, qualifiedName: 'md:KeyDescriptor');
        $key->setAttribute('use', $use);
        $data = Xml::append(parent: Xml::append(parent: $key, namespace: Xml::DSIG, qualifiedName: 'ds:KeyInfo'), namespace: Xml::DSIG, qualifiedName: 'ds:X509Data');
        Xml::append(parent: $data, namespace: Xml::DSIG, qualifiedName: 'ds:X509Certificate', text: $certificate->base64);

        return $key;
    }

    private static function endpoint(DOMElement $descriptor, string $name, Binding $binding, string $location): DOMElement
    {
        $endpoint = Xml::append(parent: $descriptor, namespace: Xml::METADATA, qualifiedName: $name);
        $endpoint->setAttribute('Binding', $binding->value);
        $endpoint->setAttribute('Location', $location);

        return $endpoint;
    }
}
