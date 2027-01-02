# KaririCode Saml

[![CI](https://github.com/KaririCode-PHP/saml/actions/workflows/ci.yml/badge.svg)](https://github.com/KaririCode-PHP/saml/actions/workflows/ci.yml)
[![Packagist](https://img.shields.io/packagist/v/kariricode/saml)](https://packagist.org/packages/kariricode/saml)
[![PHP](https://img.shields.io/badge/PHP-%5E8.4-777BB4)](composer.json)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![ARFA](https://img.shields.io/badge/ARFA-1.3%20level%201-blue)](#conformance)
[![ASVS](https://img.shields.io/badge/ASVS-5.0%20level%202-blue)](SECURITY.md)
[![Spec](https://img.shields.io/badge/Spec-4.11.0-blue)](https://github.com/KaririCode-PHP/specification/releases/tag/v4.11.0)

A SAML 2.0 service provider: single sign-on, single logout and metadata, on PHP's own XML and OpenSSL extensions.

Companies want their people to sign in to your application with the account
they already have. Their identity provider, such as Microsoft Entra ID, Okta or
Keycloak, then sends your application a signed XML document through the
browser, and your application must decide whether to trust it. This library is
your side of that exchange: it sends the user to the identity provider,
checks what comes back, and gives you the user's name and attributes, or an
exception that says which rule failed. With it you add company sign-in to a
SaaS product or an intranet, map the company's groups to your roles, and end
the session on both sides at logout.

It reads and writes plain strings, so it works with any framework or none, and
it needs no running service of its own. Behind PHP-FPM or on several servers it
needs a store they share, to refuse a document that was already used.

## Contents

- [Overview](#overview)
- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [The pending request](#the-pending-request)
- [HTTP-POST requests](#http-post-requests)
- [Single logout](#single-logout)
- [Metadata](#metadata)
- [The security policy](#the-security-policy)
- [The replay cache](#the-replay-cache)
- [Service provider](#service-provider)
- [Limits](#limits)
- [Architecture](#architecture)
- [Ecosystem](#ecosystem)
- [Errors](#errors)
- [Upgrading from 1.x](#upgrading-from-1x)
- [Conformance](#conformance)
- [Compatibility](#compatibility)
- [Development](#development)
- [Documentation](#documentation)
- [Security](#security)
- [Contributing](#contributing)
- [Changelog](#changelog)
- [License](#license)

## Overview

You describe two parties, your application (the *service provider*) and the
company's *identity provider*, and call one object. `login()` gives the
address or the form that takes the browser there; `acceptLogin()` reads the
answer. The check is narrow on purpose: one form of signature, only the keys
you configured, every rule of the Web Browser SSO profile, and each assertion
accepted once.

| You want to … | Use | See |
|---|---|---|
| sign users in through a company's identity provider | `login()` and `acceptLogin()` | [Usage](#usage) |
| read the user's e-mail, name or groups | the attributes of the accepted login | [Accept the answer](#accept-the-answer) |
| connect a new customer from the file its administrator sends | the metadata reader | [Metadata](#metadata) |
| give that administrator a file to import | `metadata()` | [Metadata](#metadata) |
| let users start from the company's portal | unsolicited responses, off by default | [The security policy](#the-security-policy) |
| receive assertions encrypted for you | decryption credentials | [The security policy](#the-security-policy) |
| sign the user out on both sides | single logout, started by either party | [Single logout](#single-logout) |

What stays in your application: the user account, the session you start from
the login, the routes, HTTPS, the storage of the private keys, and the store
for used assertions. For passwords, second factors, tokens and sessions of
your own, see
[kariricode/authenticator](https://github.com/KaririCode-PHP/authenticator);
for what the user may do,
[kariricode/authorization](https://github.com/KaririCode-PHP/authorization).

## Features

- **Sign-in, both bindings.** The request goes out by HTTP-Redirect or by an
  HTTP-POST form, signed when you or the identity provider ask for it; it can
  force a new authentication or ask for a silent one. The answer comes in by
  HTTP-POST ([Usage](#usage), [HTTP-POST requests](#http-post-requests)).
- **The accepted login.** Subject, attributes with one or many values, session
  index and end, and how the user authenticated
  ([Accept the answer](#accept-the-answer)).
- **Every rule of the profile.** Destination, issuer, status, the request it
  answers, exactly one assertion in the document, bearer confirmation, time
  window, audience and authentication statement
  ([ADR-004](docs/adr/ADR-004-the-web-browser-sso-profile-and-replay.md)).
- **Replay protection.** The ID of an assertion is kept for as long as it could
  be accepted. An in-memory cache is included; a shared one is a class of yours
  ([The replay cache](#the-replay-cache)).
- **Strict signatures.** An enveloped signature over the element that carries
  it, by an ID that is unique in the document, with exclusive canonicalization;
  RSA or ECDSA over SHA-256 or SHA-512 from an allowlist. SHA-1, XPath and
  inclusive canonicalization are refused, and the key never comes from the
  message. List several certificates while the identity provider replaces its
  key ([ADR-002](docs/adr/ADR-002-a-strict-xml-signature-verifier.md)).
- **Encrypted assertions.** RSA-OAEP with AES-GCM; AES-CBC only when you allow
  it, and then only for a signed assertion. A failure to decrypt and a
  signature that does not hold look the same
  ([ADR-003](docs/adr/ADR-003-assertion-decryption-without-an-oracle.md),
  [ADR-008](docs/adr/ADR-008-an-encrypted-assertion-is-refused-alike-until-its-signature-holds.md)).
- **Defensive XML.** UTF-8 only, no document type, no entity, no network
  access, and a size limit before parsing and while inflating
  ([SPEC-001](docs/spec/SPEC-001-saml.md)).
- **Single logout.** Started by your application or by the identity provider,
  over HTTP-Redirect, always signed ([Single logout](#single-logout)).
- **Metadata.** Writes yours, and turns the identity provider's, alone or from
  a federation's list, into settings ([Metadata](#metadata)).
- **Keys and certificates.** RSA and elliptic-curve keys from PEM; a weak key,
  or one that is not of its certificate, is refused when it is loaded
  ([ADR-001](docs/adr/ADR-001-a-service-provider-on-the-php-extensions.md)).
- **One policy object.** Algorithms, clock skew, message size and the three
  choices of the profile, with bounds
  ([The security policy](#the-security-policy)).
- **Container registration.** A service provider for a kariricode/contract
  container ([Service provider](#service-provider)).
- **Typed errors.** One class and one code for each refusal ([Errors](#errors)).

## Requirements

| Requirement | Version |
|---|---|
| PHP | 8.4 or later |
| ext-dom, ext-libxml, ext-openssl, ext-zlib | bundled with PHP |
| kariricode/contract | ^2.16 |
| kariricode/exception | ^3.0 |
| psr/clock | ^1.0 |

## Installation

```bash
composer require kariricode/saml
```

## Usage

### Send the user to the identity provider

Configure the two parties, then ask for the address. This file makes its own
keys, so it runs as it is; in production yours come from files or a secret
store, and the certificate of the identity provider from its metadata.

```php
<?php

declare(strict_types=1);

require 'vendor/autoload.php';

use KaririCode\Saml\Configuration\IdentityProviderSettings;
use KaririCode\Saml\Configuration\ServiceProviderSettings;
use KaririCode\Saml\Core\InMemoryReplayCache;
use KaririCode\Saml\Core\ServiceProvider;
use KaririCode\Saml\Core\SystemClock;
use KaririCode\Saml\Exception\SamlException;
use KaririCode\Saml\ValueObject\Certificate;
use KaririCode\Saml\ValueObject\Credential;
use KaririCode\Saml\ValueObject\PrivateKey;

/** A private key and a self-signed certificate, in PEM. */
function keyPair(string $name): array
{
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
    $certificate = openssl_csr_sign(openssl_csr_new(['commonName' => $name], $key), null, $key, 30);
    openssl_pkey_export($key, $keyPem);
    openssl_x509_export($certificate, $certificatePem);

    return [$keyPem, $certificatePem];
}

[$ourKey, $ourCertificate] = keyPair('sp.example');
[, $theirCertificate] = keyPair('idp.example');

$sp = new ServiceProvider(
    sp: new ServiceProviderSettings(
        entityId: 'https://sp.example/saml',
        assertionConsumerServiceUrl: 'https://sp.example/saml/acs',
        signingCredential: new Credential(PrivateKey::fromPem($ourKey), Certificate::fromPem($ourCertificate)),
        signAuthnRequests: true,
    ),
    idp: new IdentityProviderSettings(
        entityId: 'https://idp.example/saml',
        singleSignOnServiceUrl: 'https://idp.example/sso',
        signingCertificates: [Certificate::fromPem($theirCertificate)],
    ),
    replays: new InMemoryReplayCache(new SystemClock()),
);

// Redirect the browser to $message->url and keep $message->pending in the session.
$message = $sp->login(relayState: '/orders/42');
assert(str_starts_with($message->url, 'https://idp.example/sso?SAMLRequest='));
assert($message->pending->relayState === '/orders/42');

// The file the administrator of the identity provider imports.
assert(str_contains($sp->metadata(), 'entityID="https://sp.example/saml"'));

// What the identity provider did not sign is refused.
try {
    $sp->acceptLogin(base64_encode('<forged/>'), '/orders/42', $message->pending);
    $refused = false;
} catch (SamlException $e) {
    $refused = true;
}
assert($refused);
```

### Accept the answer

The identity provider posts `SAMLResponse` and `RelayState` to your assertion
consumer service. In this and the following examples, `DemoIdentityProvider`
and `DemoSetup` stand for it and for the setup above. They are fixtures of
this repository ([tests/Documentation](tests/Documentation)), not of the
package: replace them with your own settings and with the posted fields.

```php
use KaririCode\Saml\Configuration\IdentityProviderSettings;
use KaririCode\Saml\Configuration\ServiceProviderSettings;
use KaririCode\Saml\Core\InMemoryReplayCache;
use KaririCode\Saml\Core\ServiceProvider;
use KaririCode\Saml\Core\SystemClock;
use KaririCode\Saml\ValueObject\Certificate;
use KaririCode\Saml\ValueObject\Credential;
use KaririCode\Saml\ValueObject\PrivateKey;

$signing = new Credential(
    PrivateKey::fromPem(DemoIdentityProvider::serviceProviderKeyPem()),
    Certificate::fromPem(DemoIdentityProvider::serviceProviderCertificatePem()),
);

$sp = new ServiceProvider(
    sp: new ServiceProviderSettings(
        entityId: 'https://sp.example/saml',
        assertionConsumerServiceUrl: 'https://sp.example/saml/acs',
        singleLogoutServiceUrl: 'https://sp.example/saml/slo',
        signingCredential: $signing,
    ),
    idp: new IdentityProviderSettings(
        entityId: 'https://idp.example/saml',
        singleSignOnServiceUrl: 'https://idp.example/sso',
        signingCertificates: [Certificate::fromPem(DemoIdentityProvider::certificatePem())],
        singleLogoutServiceUrl: 'https://idp.example/slo',
    ),
    replays: new InMemoryReplayCache(new SystemClock()),
);

// 1. Send the browser to the identity provider and keep the pending request.
$message = $sp->login(relayState: '/orders/42');
$pending = $message->pending;
echo substr($message->url, 0, 36), "\n";              // https://idp.example/sso?SAMLRequest=

// 2. The identity provider posts SAMLResponse and RelayState to the consumer service.
$post = ['SAMLResponse' => DemoIdentityProvider::postResponse($pending), 'RelayState' => '/orders/42'];
$login = $sp->acceptLogin($post['SAMLResponse'], $post['RelayState'], $pending);

echo $login->nameId->value, "\n";                     // ana@example.com
echo $login->first('mail'), "\n";                     // ana@example.com
echo implode(', ', $login->values('groups')), "\n";   // staff, admins
echo $login->sessionIndex, "\n";                      // _session1
echo $login->relayState, "\n";                        // /orders/42
```

`acceptLogin()` returns a `Login` only when every rule holds; otherwise it
throws a `SamlException`. Start the application's session from the `Login`
and send the browser to the relay state only after checking that it is a
path of your own application: the identity provider echoes it unchanged.

Attribute accessors return simple text values. They skip structured values
such as a nested NameID. Require every claim your application depends on.

## The pending request

`login()` returns the AuthnRequest's ID, instant and relay state as a
`PendingRequest`. Keep it in the user's session until the response
arrives; `acceptLogin()` requires the response to answer that ID and the
relay state to match. An empty field is accepted when none was sent.
With `forceAuthn: true` the authentication instant must be at least the request
time minus the configured clock skew. Keep this flag with the other fields:

```php
use KaririCode\Saml\ValueObject\PendingRequest;

$sp = DemoSetup::serviceProvider();
$pending = $sp->login(relayState: '/reports')->pending;

$session = ['saml' => [$pending->id, $pending->issuedAt->format(DATE_ATOM), $pending->relayState, $pending->forceAuthn]];

[$id, $issuedAt, $relayState, $forceAuthn] = $session['saml'];
$restored = new PendingRequest($id, new DateTimeImmutable($issuedAt), $relayState, $forceAuthn);
echo $restored->id === $pending->id ? 'same request' : 'another request', "\n";   // same request
```

Drop it once a response arrives, accepted or not. A response that answers
no request is unsolicited: it is refused unless the policy allows it
(`allowUnsolicited`), and then `acceptLogin()` takes no pending request.

## HTTP-POST requests

When the identity provider's single sign-on service takes HTTP-POST,
`login()` returns a form instead of a URL. `html()` writes a page that posts
it, with a button for browsers without scripts; give it the nonce of your
Content-Security-Policy.

```php
use KaririCode\Saml\Configuration\IdentityProviderSettings;
use KaririCode\Saml\Configuration\ServiceProviderSettings;
use KaririCode\Saml\Core\InMemoryReplayCache;
use KaririCode\Saml\Core\ServiceProvider;
use KaririCode\Saml\Core\SystemClock;
use KaririCode\Saml\Enum\Binding;
use KaririCode\Saml\ValueObject\Certificate;

$sp = new ServiceProvider(
    sp: new ServiceProviderSettings(entityId: 'https://sp.example/saml', assertionConsumerServiceUrl: 'https://sp.example/saml/acs'),
    idp: new IdentityProviderSettings(
        entityId: 'https://idp.example/saml',
        singleSignOnServiceUrl: 'https://idp.example/sso',
        signingCertificates: [Certificate::fromPem(DemoIdentityProvider::certificatePem())],
        singleSignOnBinding: Binding::HttpPost,
    ),
    replays: new InMemoryReplayCache(new SystemClock()),
);

$message = $sp->login(relayState: '/home');
echo $message->binding === Binding::HttpPost ? 'post' : 'redirect', "\n";   // post
echo array_keys($message->fields) === ['SAMLRequest', 'RelayState'] ? 'two fields' : '?', "\n";   // two fields
echo str_contains($message->html(cspNonce: 'r4nd0m'), '<script nonce="r4nd0m">') ? 'nonce set' : '?', "\n";   // nonce set
```

Requests are signed when `signAuthnRequests` is set or the identity
provider's metadata asks for it (`wantAuthnRequestsSigned`): in the query
for HTTP-Redirect, in the XML for HTTP-POST. Signing needs a
`signingCredential`; without one, `login()` throws `InvalidSettingException`
(SAML_4880).

## Single logout

`logout()` sends a signed LogoutRequest for the subject of a login, over
HTTP-Redirect; `acceptLogoutResponse()` reads the answer. When the identity
provider starts the logout, `acceptLogoutRequest()` reads its request and
`logoutResponse()` answers it. Pass the raw query string
(`$_SERVER['QUERY_STRING']`): the signature covers the parameters as they
were encoded.

```php
use KaririCode\Saml\ValueObject\NameId;

$sp = DemoSetup::serviceProvider();

// The service provider starts the logout, for the subject of a login.
$message = $sp->logout(new NameId('ana@example.com'), sessionIndex: '_session1', relayState: '/');
echo substr($message->url, 0, 36), "\n";   // https://idp.example/slo?SAMLRequest=

// The identity provider starts it.
$request = $sp->acceptLogoutRequest(DemoIdentityProvider::logoutRequestQuery());
echo $request->nameId->value, ' ', implode(',', $request->sessionIndexes), "\n";   // ana _session1,_session2
// ... end the local sessions of that subject, then answer:
$answer = $sp->logoutResponse($request);
echo substr($answer->url, 0, 37), "\n";   // https://idp.example/slo?SAMLResponse=
```

Every logout message must be signed by the other party; an unsigned one is
refused. Logout needs `singleLogoutServiceUrl` on both sides and a signing
credential.

## Metadata

`metadata()` writes the service provider's metadata for the identity
provider to import. `MetadataReader` turns an identity provider's metadata
into `IdentityProviderSettings`; from an aggregate, name the entity.

```php
use KaririCode\Saml\Core\Metadata\MetadataReader;
use KaririCode\Saml\ValueObject\Certificate;

$ours = DemoSetup::serviceProvider()->metadata();
echo str_contains($ours, 'entityID="https://sp.example/saml"') ? 'published' : '?', "\n";   // published

$certificate = Certificate::fromPem(DemoIdentityProvider::certificatePem())->base64;
$theirs = <<<XML
    <md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example/saml">
      <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAuthnRequestsSigned="true">
        <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{$certificate}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
        <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example/slo"/>
        <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example/sso"/>
      </md:IDPSSODescriptor>
    </md:EntityDescriptor>
    XML;

$idp = (new MetadataReader())->identityProvider($theirs, entityId: 'https://idp.example/saml');
echo $idp->singleSignOnServiceUrl, ' ', $idp->wantAuthnRequestsSigned ? 'signed' : 'unsigned', "\n";   // https://idp.example/sso signed
```

Metadata carries the keys you will trust, so fetch it over a channel you
trust, or verify its signature before reading it; the reader does not.
Certificates are used as keys: their validity dates and issuers are not
checked, as the SAML V2.0 Metadata Interoperability Profile prescribes.

## The security policy

`SecurityPolicy`, the `security` setting of `ServiceProviderSettings`, holds
every choice that weakens or strengthens the checks:

| Setting | Default | Range |
|---|---|---|
| `signatureAlgorithms` | RSA and ECDSA over SHA-256 and SHA-512 | a non-empty list of `SignatureAlgorithm` |
| `digestAlgorithms` | SHA-256, SHA-512 | a non-empty list of `DigestAlgorithm` |
| `blockCiphers` | AES-128, AES-192 and AES-256 in GCM | a non-empty list of `BlockCipher`; CBC only by choice |
| `clockSkew` | 120 seconds | 0 to 300 |
| `maxMessageBytes` | 262144 | 4096 to 10485760 |
| `wantAssertionsSigned` | `true` | the assertion must carry its own signature |
| `wantAssertionsEncrypted` | `false` | a plain assertion is refused; needs `decryptionCredentials` |
| `allowUnsolicited` | `false` | accept responses no request asked for |

```php
use KaririCode\Saml\Configuration\SecurityPolicy;
use KaririCode\Saml\Enum\BlockCipher;
use KaririCode\Saml\Exception\SamlConfigurationException;

$legacy = new SecurityPolicy(blockCiphers: [BlockCipher::Aes256Gcm, BlockCipher::Aes128Cbc], clockSkew: 60);
echo count($legacy->blockCiphers), ' ciphers, skew ', $legacy->clockSkew, "\n";   // 2 ciphers, skew 60

try {
    new SecurityPolicy(clockSkew: 600);
} catch (SamlConfigurationException $e) {
    echo $e->getMessage(), "\n";   // [SAML_4880] The setting "clockSkew" must be between 0 and 300 seconds.
}
```

With `wantAssertionsSigned` off, a signed response is enough for a plain or
AES-GCM assertion; an AES-CBC assertion must still be signed itself, since
CBC does not protect what it encrypts.

## The replay cache

An assertion is accepted once. `acceptLogin()` records its ID in a
`ReplayCache` until the assertion could no longer be accepted (its last
`NotOnOrAfter` plus the clock skew). `InMemoryReplayCache` lives in one
process: enough for tests and for one long-running worker, not for PHP-FPM
or several servers, where every request starts with an empty cache.
Implement `ReplayCache` on a store all servers share, with an atomic
"add if absent":

```php
// illustrative — needs ext-redis and a Redis server
use KaririCode\Saml\Contract\ReplayCache;

final class RedisReplayCache implements ReplayCache
{
    public function __construct(private \Redis $redis) {}

    #[\Override]
    public function consume(string $id, DateTimeImmutable $expiresAt): bool
    {
        return $this->redis->set('saml:assertion:' . $id, '1', ['nx', 'exat' => $expiresAt->getTimestamp()]) === true;
    }
}
```

## Service provider

`SamlServiceProvider` registers the `ServiceProvider` and a
`MetadataReader` in a kariricode/contract container.

```php
use KaririCode\Contract\DI\BindableContainer;
use KaririCode\Saml\Core\InMemoryReplayCache;
use KaririCode\Saml\Core\Metadata\MetadataReader;
use KaririCode\Saml\Core\ServiceProvider;
use KaririCode\Saml\Core\SystemClock;
use KaririCode\Saml\Provider\SamlServiceProvider;

$container = new class implements BindableContainer {
    /** @var array<string, mixed> */
    private array $instances = [];

    public function get(string $id): mixed { return $this->instances[$id] ?? null; }
    public function has(string $id): bool { return isset($this->instances[$id]); }
    public function bind(string $abstract, callable|string|null $concrete, bool $singleton = false): void {}
    public function instance(string $abstract, mixed $value): void { $this->instances[$abstract] = $value; }
};

(new SamlServiceProvider(
    sp: DemoSetup::spSettings(),
    idp: DemoSetup::idpSettings(),
    replays: new InMemoryReplayCache(new SystemClock()),
))->register($container);

echo $container->get(ServiceProvider::class) instanceof ServiceProvider ? 'bound' : '?', "\n";   // bound
echo $container->get(MetadataReader::class) instanceof MetadataReader ? 'bound' : '?', "\n";     // bound
```

## Limits

- One `ServiceProvider` object trusts one identity provider. For one per
  customer, build one object each and choose it before the login starts.
- The package has no replay cache that several processes share: under PHP-FPM
  the in-memory one refuses nothing, so write one before you go live
  ([The replay cache](#the-replay-cache)).
- The test suite reads responses signed by the signxml library and by its own
  identity provider; no commercial identity provider is part of it.
- Service provider only: no identity provider, no artifact binding, no
  SOAP, no ECP, no attribute queries, no NameID management.
- Logout over HTTP-Redirect only, and Redirect signatures with RSA only.
- `saml:EncryptedID` and `saml:BaseID` subjects are refused; the subject is
  a `saml:NameID`.
- One `xenc:EncryptedKey` per encrypted assertion; RSA-OAEP with SHA-1 as
  the OAEP and MGF1 digest, which PHP 8.4's OpenSSL binding decrypts.
- RSA keys of at least 2048 bits and ECDSA on P-256, P-384 or P-521.
- Metadata is read, not verified: its trust comes from how you obtain it.
- A logout request is not recorded as used: the same signed request is
  accepted again until its `NotOnOrAfter`, or without end when it has none.
- SAML_4827 does not say why an encrypted assertion was refused: the key does
  not open it, or its signature is missing or does not hold.
- AES-CBC does not protect what it encrypts. If you allow it, the time a
  refusal takes can still depend on the content; use AES-GCM where you can.
- A message made to be slow can take a few seconds of CPU time with the default
  `maxMessageBytes` of 256 KiB; an ordinary one of that size takes less than a
  tenth of a second. The time can grow faster than the size, so raise the limit
  only as far as your identity provider needs, and limit how often one client
  may post to your consumer service.

[SPEC-001 §10](docs/spec/SPEC-001-saml.md#10-known-limits) lists them with
their reasons.

## Architecture

| Path | Files | Role |
|---|---|---|
| `src/Core` | 8 | `ServiceProvider`, `InMemoryReplayCache`, `SystemClock`, and `Ids`, `Instant`, `KeyFacts`, `Quietly`, `Url` (`@internal`) |
| `src/Core/Xml` | 6 | the loader, the signature verifier and signer, the decrypter, ECDSA encoding and the DOM helpers (`@internal`) |
| `src/Core/Message` | 6 | the readers of responses, assertions and logout messages, and the message factory (`@internal`) |
| `src/Core/Binding` | 2 | `RedirectBinding`, `PostBinding` (`@internal`) |
| `src/Core/Metadata` | 2 | `MetadataReader`, `MetadataWriter` |
| `src/Configuration` | 3 | `ServiceProviderSettings`, `IdentityProviderSettings`, `SecurityPolicy` |
| `src/ValueObject` | 9 | `Login`, `NameId`, `Attribute`, `PendingRequest`, `OutboundMessage`, `LogoutRequestReceived`, `Certificate`, `PrivateKey`, `Credential` |
| `src/Enum` | 5 | `Binding`, `SignatureAlgorithm`, `DigestAlgorithm`, `BlockCipher`, `KeyTransport` |
| `src/Exception` | 45 | `SamlCode`, `SamlException`, the four interfaces of the blocks, and one final exception per failure |
| `src/Contract` | 1 | `ReplayCache` |
| `src/Provider` | 1 | `SamlServiceProvider` |

Details: [docs/README.md](docs/README.md).

## Ecosystem

```text
browser ─▶ login() ─▶ HTTP-Redirect / HTTP-POST ─▶ identity provider
browser ◀─ acceptLogin(SAMLResponse) ◀── HTTP-POST ◀─┘
             ├─ XmlLoader ─▶ size, UTF-8, no DTD, no entity, no network
             ├─ SignatureVerifier ─▶ the configured certificates only
             ├─ AssertionDecrypter ─▶ RSA-OAEP + AES-GCM
             ├─ the profile rules ─▶ destination, issuer, status, bearer, time, audience
             └─ ReplayCache ─▶ Login
kariricode/exception ^3.0   family bases · SAML 4800–4899
```

The package reads strings — the form field, the raw query string — so it
works with any framework; the application starts its own session from the
`Login`.

## Errors

Codes come from block 4800–4899, which `CODE-BLOCKS.md` of
`kariricode/exception` registers for kariricode/saml under the prefix SAML.
`$e->errorCode` is the `SamlCode` case and `getCode()` its integer.
Messages start with `[SAML_48xx]` and name the rule that failed and the
names SAML gives elements, attributes, parameters and settings; never a
URL, an entity ID, an ID or a value the message gave (Specification E-047).
What the message gave is typed data on the failure: `$expected`, `$found`,
`$statusCodes`, `$statusMessage`, `$algorithm`, `$id`, `$version`, `$value`,
…. Log them; show the user a page of your own. Every failure is one final
class, whose private constructor fixes its code, on the kariricode/exception
base of its family, and each named constructor states one rule. Every
exception implements `SamlException`; `MessageRejectedException` (Protocol)
takes the failures of a message that cannot be read,
`SignatureRejectedException` and `LoginRejectedException`
(Unauthenticated) those of what cannot be trusted, and
`SamlConfigurationException` (Configuration) those of a setting
([ADR-006](docs/adr/ADR-006-exceptions-and-the-saml-code-block.md),
[ADR-007](docs/adr/ADR-007-one-class-per-failure.md)).

| Code | `SamlCode` case | Exception (family) | Named constructors | Meaning |
|---|---|---|---|---|
| SAML_4800 | `EmptyMessage` | `EmptyMessageException` (Protocol) | `noContent` | the message is empty |
| SAML_4801 | `MessageTooLarge` | `MessageTooLargeException` (Protocol) | `beyond` | larger than `maxMessageBytes` |
| SAML_4802 | `MalformedXml` | `MalformedXmlException` (Protocol) | `notWellFormed` | not well-formed XML |
| SAML_4803 | `DocumentTypeDeclaration` | `DocumentTypeDeclarationException` (Protocol) | `declared` | a DOCTYPE or an ENTITY |
| SAML_4804 | `UnexpectedEncoding` | `UnexpectedEncodingException` (Protocol) | `notUtf8Markup`, `otherEncodingDeclared` | not UTF-8, or not starting with `<` |
| SAML_4805 | `UnexpectedElement` | `UnexpectedElementException` (Protocol) | `notExactlyOne`, `notTheMessage`, `textExpected` | an element the schema does not put there, or a missing one |
| SAML_4806 | `MissingAttribute` | `MissingAttributeException` (Protocol) | `on` | a required attribute absent or empty |
| SAML_4807 | `InvalidEncoding` | `InvalidEncodingException` (Protocol) | `of` | base64 or DEFLATE that does not decode |
| SAML_4808 | `BindingParameter` | `BindingParameterException` (Protocol) | `missing`, `repeated`, `relayStateMismatch` | a binding parameter missing, repeated or not matching |
| SAML_4809 | `RelayStateTooLong` | `RelayStateTooLongException` (Protocol) | `beyond80Bytes` | RelayState over 80 bytes |
| SAML_4810 | `UnsupportedVersion` | `UnsupportedVersionException` (Protocol) | `notSaml20` | not SAML 2.0 |
| SAML_4811 | `InvalidTimestamp` | `InvalidTimestampException` (Protocol) | `notUtcDateTime`, `noSuchDate` | an instant that is not UTC `xs:dateTime` |
| SAML_4820 | `SignatureMissing` | `SignatureMissingException` (Unauthenticated) | `on` | an element that must be signed is not |
| SAML_4821 | `SignatureInvalid` | `SignatureInvalidException` (Unauthenticated) | `noCertificateVerifies` | no configured certificate verifies the signature |
| SAML_4822 | `DigestMismatch` | `DigestMismatchException` (Unauthenticated) | `changedAfterSigning` | the element changed after it was signed |
| SAML_4823 | `AlgorithmNotAllowed` | `AlgorithmNotAllowedException` (Unauthenticated) | `signatureAlgorithm`, `digestAlgorithm`, `canonicalization`, `transformChain`, `encryptedDataType`, `encryptionAlgorithm`, `keyTransport` | an algorithm or transform outside the allowlist |
| SAML_4824 | `ReferenceMismatch` | `ReferenceMismatchException` (Unauthenticated) | `notTheSignedElement` | the signature references something else |
| SAML_4825 | `DuplicateId` | `DuplicateIdException` (Unauthenticated) | `onSeveralElements` | the ID appears twice |
| SAML_4826 | `MalformedSignature` | `MalformedSignatureException` (Unauthenticated) | `severalSignatures`, `signatureChildren`, `signedInfoChildren`, `inclusiveNamespacesOnly`, `tooManyPrefixes`, `tooManyNamespaces`, `tooLong`, `notBase64`, `ecdsaLength`, `ecdsaNotDer` | the signature's structure |
| SAML_4827 | `DecryptionFailed` | `DecryptionFailedException` (Unauthenticated) | `couldNotDecrypt` | the encrypted assertion does not decrypt, or its signature is missing or does not hold |
| SAML_4828 | `EncryptionRequired` | `EncryptionRequiredException` (Unauthenticated) | `inTheClear` | a plain assertion when encryption is required |
| SAML_4850 | `StatusNotSuccess` | `StatusNotSuccessException` (Unauthenticated) | `answered` | the identity provider did not succeed; `$e->statusCodes`, `$e->statusMessage` |
| SAML_4851 | `IssuerMismatch` | `IssuerMismatchException` (Unauthenticated) | `notTheIdentityProvider`, `notAnEntity` | another issuer |
| SAML_4852 | `DestinationMismatch` | `DestinationMismatchException` (Unauthenticated) | `elsewhere`, `missing` | sent to another endpoint, or signed without Destination |
| SAML_4853 | `InResponseToMismatch` | `InResponseToMismatchException` (Unauthenticated) | `answersNoRequest`, `answersAnotherRequest`, `noPendingRequest` | answers another request, or none |
| SAML_4854 | `UnsolicitedResponse` | `UnsolicitedResponseException` (Unauthenticated) | `notAccepted` | answers no request, and that is not allowed |
| SAML_4855 | `AssertionCount` | `AssertionCountException` (Unauthenticated) | `notOne` | not exactly one assertion in the document |
| SAML_4856 | `NotYetValid` | `NotYetValidException` (Unauthenticated) | `element` | before `NotBefore` |
| SAML_4857 | `Expired` | `ExpiredException` (Unauthenticated) | `element` | at or after `NotOnOrAfter` |
| SAML_4858 | `AudienceMismatch` | `AudienceMismatchException` (Unauthenticated) | `otherAudience`, `noAudienceRestriction` | not addressed to this service provider |
| SAML_4859 | `NoBearerConfirmation` | `NoBearerConfirmationException` (Unauthenticated) | `none`, `noData`, `otherRecipient`, `noNotOnOrAfter`, `carriesNotBefore`, `expired`, `otherRequest` | no bearer confirmation holds |
| SAML_4860 | `Replayed` | `AssertionReplayedException` (Unauthenticated) | `alreadyUsed` | the assertion was already used |
| SAML_4861 | `NoAuthnStatement` | `NoAuthnStatementException` (Unauthenticated) | `none` | no authentication statement |
| SAML_4862 | `UnknownCondition` | `UnknownConditionException` (Unauthenticated) | `cannotEvaluate` | a condition the service provider cannot evaluate |
| SAML_4863 | `MissingSubject` | `MissingSubjectException` (Unauthenticated) | `otherIdentifier`, `noNameId`, `emptyNameId`, `logoutWithoutNameId` | no usable `saml:NameID` |
| SAML_4880 | `InvalidSetting` | `InvalidSettingException` (Configuration) | `notAbsoluteUrl`, `malformedEntityId`, `noSigningCertificates`, `signingCredentialRequired`, `requestAlgorithmOfAnotherKey`, `redirectNeedsRsa`, `algorithmOfAnotherKey`, `decryptionCredentialsNotCredentials`, `noDecryptionCredential`, `idpLogoutUrlRequired`, `spLogoutUrlRequired`, `clockSkewOutOfRange`, `maxMessageBytesOutOfRange`, `notAListOf` | a setting out of its rules |
| SAML_4881 | `InvalidCertificate` | `InvalidCertificateException` (Configuration) | `noPemBlock`, `notBase64`, `notX509`, `weakKey` | a certificate that is not X.509 or has a weak key |
| SAML_4882 | `InvalidPrivateKey` | `InvalidPrivateKeyException` (Configuration) | `notPem`, `weakKey`, `notOfCertificate`, `cannotSign` | a private key that cannot be read or is weak |
| SAML_4883 | `InvalidMetadata` | `InvalidMetadataException` (Configuration) | `noIdentityProvider`, `noSuchEntity`, `severalEntities`, `noSingleSignOn`, `noSigningCertificate`, `unreadable` | metadata that describes no usable identity provider |

```php
use KaririCode\Saml\Exception\AssertionReplayedException;
use KaririCode\Saml\Exception\LoginRejectedException;
use KaririCode\Saml\Exception\SamlCode;
use KaririCode\Saml\Exception\SamlException;

$sp = DemoSetup::serviceProvider();
$pending = $sp->login()->pending;
$response = DemoIdentityProvider::postResponse($pending);
$sp->acceptLogin($response, null, $pending);

try {
    $sp->acceptLogin($response, null, $pending);   // the same response again
} catch (SamlException $e) {
    var_dump($e instanceof LoginRejectedException, $e->errorCode === SamlCode::Replayed);   // bool(true) bool(true)
    echo $e->getMessage(), "\n";   // [SAML_4860] The assertion was already used.
    var_dump($e instanceof AssertionReplayedException && $e->id !== '');   // bool(true)
}
```

## Upgrading from 1.x

2.0.0 keeps the codes, the families and the meaning of every failure, and
`catch` of the four names of 1.x keeps working: they are now the
interfaces of their blocks. What changes is how a failure is built and
read: the named constructors of 1.x are gone, each code has its own final
class, no message repeats a value the message gave, and the status codes of
a refused login are on `StatusNotSuccessException`
([ADR-007](docs/adr/ADR-007-one-class-per-failure.md)).

| 1.x | 2.0 |
|---|---|
| `MessageRejectedException::empty()`, `tooLarge()`, `malformed($reason)`, `documentType()` | `EmptyMessageException::noContent()`, `MessageTooLargeException::beyond()`, `MalformedXmlException::notWellFormed($libxmlCode, $libxmlLine)`, `DocumentTypeDeclarationException::declared()` |
| `MessageRejectedException::encoding()` | `UnexpectedEncodingException::notUtf8Markup()`, `otherEncodingDeclared()` |
| `MessageRejectedException::unexpectedElement()`, `missingElement()` | `UnexpectedElementException::notTheMessage()`, `textExpected()`, `notExactlyOne()` |
| `MessageRejectedException::missingAttribute()` | `MissingAttributeException::on()` |
| `MessageRejectedException::invalidEncoding($what)` | `InvalidEncodingException::of($field)` |
| `MessageRejectedException::bindingParameter($parameter, $rule)` | `BindingParameterException::missing()`, `repeated()`, `relayStateMismatch()` |
| `MessageRejectedException::relayStateTooLong()` | `RelayStateTooLongException::beyond80Bytes()` |
| `MessageRejectedException::unsupportedVersion()` | `UnsupportedVersionException::notSaml20()` |
| `MessageRejectedException::invalidTimestamp()` | `InvalidTimestampException::notUtcDateTime()`, `noSuchDate()` |
| `SignatureRejectedException::missing()`, `invalid()`, `digestMismatch()` | `SignatureMissingException::on()`, `SignatureInvalidException::noCertificateVerifies()`, `DigestMismatchException::changedAfterSigning()` |
| `SignatureRejectedException::algorithmNotAllowed($kind, $algorithm)` | the 7 named constructors of `AlgorithmNotAllowedException`, one per kind |
| `SignatureRejectedException::referenceMismatch()`, `duplicateId()` | `ReferenceMismatchException::notTheSignedElement()`, `DuplicateIdException::onSeveralElements()` |
| `SignatureRejectedException::malformed($reason)` | the named constructors of `MalformedSignatureException`, one per rule |
| `SignatureRejectedException::decryptionFailed()`, `encryptionRequired()` | `DecryptionFailedException::couldNotDecrypt()`, `EncryptionRequiredException::inTheClear()` |
| `LoginRejectedException::status()` | `StatusNotSuccessException::answered()` |
| `LoginRejectedException::issuer()` | `IssuerMismatchException::notTheIdentityProvider()`, `notAnEntity()` |
| `LoginRejectedException::destination()`, `missingDestination()` | `DestinationMismatchException::elsewhere()`, `missing()` |
| `LoginRejectedException::inResponseTo()`, `solicited()`, `unsolicited()` | `InResponseToMismatchException::answersNoRequest()`, `answersAnotherRequest()`, `noPendingRequest()`; `UnsolicitedResponseException::notAccepted()` |
| `LoginRejectedException::assertionCount()`, `notYetValid()`, `expired()` | `AssertionCountException::notOne()`, `NotYetValidException::element()`, `ExpiredException::element()` |
| `LoginRejectedException::audience()` | `AudienceMismatchException::otherAudience()`, `noAudienceRestriction()` |
| `LoginRejectedException::noBearerConfirmation($reason)` | the 7 named constructors of `NoBearerConfirmationException` |
| `LoginRejectedException::replayed()`, `noAuthnStatement()`, `unknownCondition()` | `AssertionReplayedException::alreadyUsed()`, `NoAuthnStatementException::none()`, `UnknownConditionException::cannotEvaluate()` |
| `LoginRejectedException::missingSubject($reason)` | `MissingSubjectException::otherIdentifier()`, `noNameId()`, `emptyNameId()`, `logoutWithoutNameId()` |
| `SamlConfigurationException::invalidSetting($setting, $rule)` | the 14 named constructors of `InvalidSettingException` |
| `SamlConfigurationException::invalidCertificate($reason)` | `InvalidCertificateException::noPemBlock()`, `notBase64()`, `notX509()`, `weakKey()` |
| `SamlConfigurationException::invalidPrivateKey($reason)` | `InvalidPrivateKeyException::notPem()`, `weakKey()`, `notOfCertificate()`, `cannotSign()` |
| `SamlConfigurationException::invalidMetadata($reason)` | `InvalidMetadataException::noIdentityProvider()`, `noSuchEntity()`, `severalEntities()`, `noSingleSignOn()`, `noSigningCertificate()`, `unreadable()` |

## Conformance

This revision declares KaririCode Specification 4.11.0, ARFA 1.3 level 1 and ASVS 5.0 level 2 (`composer.json`, `extra.kariricode`). Its quality record is [QD-V4110-COMPLIANCE](docs/quality/QD-V4110-COMPLIANCE.md).

| Standard | Declared in `composer.json` |
|---|---|
| KaririCode Specification | 4.11.0 |
| ARFA | 1.3, level 1 |
| OWASP ASVS | 5.0, level 2 |
| Error codes | SAML 4800–4899 |

The documents it follows: SAML 2.0 Core, Bindings, Profiles and Metadata
(OASIS Standard, 15 March 2005, with the Approved Errata 2009), XML
Signature Syntax and Processing 1.1, XML Encryption Syntax and Processing
1.1, Exclusive XML Canonicalization 1.0 and RFC 9231 for the algorithm
identifiers ([SPEC-001 §1](docs/spec/SPEC-001-saml.md#1-scope)). The ASVS
5.0 requirements the package touches, with the tests behind them:
[SECURITY.md](SECURITY.md#asvs-50-requirement-map).

## Compatibility

The 69 `@api` types are covered: within 2.x, a release does not remove or
rename a type, a public method, a public property, a constant or an enum
case, and does not change a signature in a way that breaks a caller
(KaririCode Specification 4.11.0 §32.3). The promise also covers the codes of
`SamlCode` and the defaults of `SecurityPolicy`, which a release may only
make stricter in a major version. Message texts are not part of it; the 19
types of `Core\Binding`, `Core\Message`, `Core\Xml` and the helpers of
`Core` are `@internal`.

2.1.0 makes four exceptions: each refuses something that 2.0.1 accepted. The
first three are for security, the last corrects a defect.

- A signed message is refused when a `PrefixList` has more than 16 prefixes or
  256 bytes, when more than 64 namespace declarations lie between the root and
  an element, or when `ds:SignedInfo` has more than 8,192 bytes (SAML_4826,
  [ADR-002](docs/adr/ADR-002-a-strict-xml-signature-verifier.md)).
- An encrypted assertion that starts with a malformed XML declaration is
  refused (SAML_4827,
  [ADR-008](docs/adr/ADR-008-an-encrypted-assertion-is-refused-alike-until-its-signature-holds.md)).
- An assertion is refused when a malformed bearer confirmation follows a valid
  one (SAML_4805 or SAML_4811,
  [ADR-004](docs/adr/ADR-004-the-web-browser-sso-profile-and-replay.md)).
- `login()` needs a `signingCredential` when the metadata of the identity
  provider says `WantAuthnRequestsSigned="1"`, as it already did for `"true"`
  (SAML_4880, [ADR-005](docs/adr/ADR-005-bindings-and-single-logout.md)).

Two refusals of 2.0.1 have another code, also for security. An encrypted
assertion whose signature is missing, malformed or wrong now has SAML_4827
instead of the code of the rule it breaks (ADR-008), and a message whose
signature and digest are both wrong has SAML_4821 instead of SAML_4822
(ADR-002).

## Development

The commands run on [KaririCode Devkit](https://github.com/KaririCode-PHP/devkit):
install once the `kcode` release that `.github/workflows/ci.yml` pins by
version and SHA-256. `devkit.php` pins the tools, `devkit.lock` locks what they
install, and `require-dev` is empty.

```bash
composer install    # the runtime, from composer.lock
kcode init          # the toolchain pinned in devkit.php, into .kcode/
composer check      # every gate CI runs, in order
composer security   # validate, audit of both locks, secret scan, fail-closed tests
composer sbom       # CycloneDX 1.5 to sbom.cdx.json
```

| Composer script | Runs | Checks |
|---|---|---|
| `cs-check`, `cs-fix` | `kcode cs:fix --check`, `kcode cs:fix` | PER Coding Style 3.0 |
| `phpstan` | `kcode run phpstan analyse` | PHPStan at level max, no baseline |
| `psalm` | `kcode run psalm` | Psalm at error level 1, no baseline |
| `complexity` | `kcode complexity` | the budgets of Spec §13 |
| `perf-audit` | `kcode perf:audit` | the loops of Spec §13.3 |
| `test`, `test-unit`, `test-conformance` | `kcode test` | every suite, or one |
| `mutation` | `kcode run infection` | MSI and covered MSI of at least 80%, over the unit suite |
| `check` | the scripts above, in CI order | every gate |
| `security` | `composer audit` of both locks, `kcode secret:scan`, `kcode test --group=fail-closed` | advisories, secrets, and that hostile messages are refused |
| `sbom` | `kcode sbom` | a CycloneDX 1.5 SBOM |
| `assure` | `kcode assure` | the gates of `check` and the dependency audit, as one decision |

The tests make their keys at run time; the repository holds certificates
and signed fixtures only. `kcode docs:examples:run` runs the PHP examples
of this README with the demo identity provider of `tests/Documentation`.

## Documentation

- [SPEC-001: kariricode/saml 2.1.0](docs/spec/SPEC-001-saml.md)
- [Architecture decision records](docs/adr) (8)
- [QD-V4110-COMPLIANCE: kariricode/saml 2.1.0](docs/quality/QD-V4110-COMPLIANCE.md)
- [QD-V480-COMPLIANCE: kariricode/saml](docs/quality/QD-V480-COMPLIANCE.md)
- [QD-V460-COMPLIANCE: kariricode/saml](docs/quality/QD-V460-COMPLIANCE.md)
- [KaririCode\Saml — Documentation](docs/README.md)

## Security

Everything the browser carries is attacker-controlled: the response, the
relay state, the query of a logout. The package parses it within a size
limit and without a document type, verifies signatures with the keys you
configured over exactly the element it then reads, refuses an
encrypted assertion without telling why until its signature holds, and applies the profile's rules before
it returns a `Login`. See [SECURITY.md](SECURITY.md) for the threat model
and the ASVS 5.0 requirement map.

Report a vulnerability privately, as [SECURITY.md](SECURITY.md) describes;
please do not open a public issue.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the setup and the code rules.
Questions and bug reports go to
[GitHub issues](https://github.com/KaririCode-PHP/saml/issues); pull
requests must pass `composer check`.

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](https://github.com/KaririCode-PHP/devkit/blob/main/LICENSE) © Walmir Silva / KaririCode Framework
