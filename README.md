# KaririCode Saml

[![CI](https://github.com/KaririCode-PHP/saml/actions/workflows/ci.yml/badge.svg)](https://github.com/KaririCode-PHP/saml/actions/workflows/ci.yml)
[![Packagist](https://img.shields.io/packagist/v/kariricode/saml)](https://packagist.org/packages/kariricode/saml)
[![PHP](https://img.shields.io/badge/PHP-%5E8.4-777BB4)](composer.json)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![ARFA](https://img.shields.io/badge/ARFA-1.3%20level%201-blue)](#conformance)
[![ASVS](https://img.shields.io/badge/ASVS-5.0%20level%202-blue)](SECURITY.md)

A SAML 2.0 service provider for PHP 8.4: single sign-on over HTTP-Redirect and HTTP-POST, single logout, metadata, and a strict XML signature verifier and assertion decrypter on ext-dom and ext-openssl, with no XML security library.

An application that signs its users in through a corporate identity
provider — Microsoft Entra ID, Okta, Keycloak, Google Workspace, ADFS —
receives a signed XML document through the browser and must decide whether
to trust it. Most SAML vulnerabilities of the last decade live in that
decision: signature wrapping, comments that cut a name in two, entities
that read local files, algorithms an attacker picks. This package makes the
decision narrowly: one signature form, one canonicalization, the keys you
configured and nothing the message offers, the rules of the Web Browser SSO
profile checked one by one, and a replay cache so an assertion is used
once. Each refusal is an exception with its own code.

## Contents

- [Overview](#overview)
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
- [Conformance](#conformance)
- [Compatibility](#compatibility)
- [Development](#development)
- [Documentation](#documentation)
- [Security](#security)
- [Contributing](#contributing)
- [Changelog](#changelog)
- [License](#license)

## Overview

- **One entry point.** `ServiceProvider` builds the AuthnRequest, reads the
  samlp:Response posted to the assertion consumer service, runs single
  logout and writes the service provider's metadata. It returns a `Login`
  or throws ([ADR-001](docs/adr/ADR-001-a-service-provider-on-the-php-extensions.md)).
- **A strict signature verifier.** An enveloped signature over the element
  that carries it, by its ID, with exclusive canonicalization; the ID must be
  unique in the document; RSA and ECDSA over SHA-256 or SHA-512 from an
  allowlist; SHA-1, XPath, inclusive canonicalization and `ds:Object` are
  refused; the key comes from your configuration, never from `ds:KeyInfo`
  ([ADR-002](docs/adr/ADR-002-a-strict-xml-signature-verifier.md)).
- **Decryption without an oracle.** RSA-OAEP for the key and AES-GCM for
  the assertion; AES-CBC only when you allow it, and then only for a signed
  assertion; every failure after the algorithm check is the same exception
  with the same message ([ADR-003](docs/adr/ADR-003-assertion-decryption-without-an-oracle.md)).
- **The profile, checked.** Destination, issuer, status, InResponseTo,
  exactly one assertion in the whole document, a bearer confirmation for
  this consumer service, the time window with a bounded clock skew, the
  audience, the authentication statement, and a replay cache that keeps an
  assertion ID as long as it could be accepted
  ([ADR-004](docs/adr/ADR-004-the-web-browser-sso-profile-and-replay.md)).
- **XML read defensively.** UTF-8 only, no document type declaration, no
  entity, no network, a size limit before parsing and a bounded inflate for
  HTTP-Redirect.
- **Logout over HTTP-Redirect**, signed with RSA, both ways
  ([ADR-005](docs/adr/ADR-005-bindings-and-single-logout.md)).

## Requirements

| Requirement | Version |
|---|---|
| PHP | 8.4 or later |
| ext-dom, ext-libxml, ext-openssl, ext-zlib | bundled with PHP |
| kariricode/contract | ^2.16 |
| kariricode/exception | ^2.1.13 |
| psr/clock | ^1.0 |

## Installation

```bash
composer require kariricode/saml
```

## Usage

Configure the two parties, send the browser to the identity provider, and
read what it posts back. In production the keys and certificates come from
files or a secret store; in the examples a demo identity provider makes
them at run time.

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

## The pending request

`login()` returns the AuthnRequest's ID, instant and relay state as a
`PendingRequest`. Keep it in the user's session until the response
arrives; `acceptLogin()` requires the response to answer that ID and the
relay state to match. Store its fields, not the object:

```php
use KaririCode\Saml\ValueObject\PendingRequest;

$sp = DemoSetup::serviceProvider();
$pending = $sp->login(relayState: '/reports')->pending;

$session = ['saml' => [$pending->id, $pending->issuedAt->format(DATE_ATOM), $pending->relayState]];

[$id, $issuedAt, $relayState] = $session['saml'];
$restored = new PendingRequest($id, new DateTimeImmutable($issuedAt), $relayState);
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
for HTTP-Redirect, in the XML for HTTP-POST.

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

- Service provider only: no identity provider, no artifact binding, no
  SOAP, no ECP, no attribute queries, no NameID management.
- Logout over HTTP-Redirect only, and Redirect signatures with RSA only.
- `saml:EncryptedID` and `saml:BaseID` subjects are refused; the subject is
  a `saml:NameID`.
- One `xenc:EncryptedKey` per encrypted assertion; RSA-OAEP with SHA-1 as
  the OAEP and MGF1 digest, which PHP 8.4's OpenSSL binding decrypts.
- RSA keys of at least 2048 bits and ECDSA on P-256, P-384 or P-521.
- Metadata is read, not verified: its trust comes from how you obtain it.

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
| `src/Exception` | 6 | `SamlCode`, `SamlException` and four exceptions |
| `src/Contract` | 1 | `ReplayCache` |
| `src/Provider` | 1 | `SamlServiceProvider` |

Details: [docs/README.md](docs/README.md). Quality gates and measured
results: [QD-V460](docs/quality/QD-V460-COMPLIANCE.md). Working on the
package: [CONTRIBUTING.md](CONTRIBUTING.md). Security policy:
[SECURITY.md](SECURITY.md).

## Ecosystem

```text
browser ─▶ login() ─▶ HTTP-Redirect / HTTP-POST ─▶ identity provider
browser ◀─ acceptLogin(SAMLResponse) ◀── HTTP-POST ◀─┘
             ├─ XmlLoader ─▶ size, UTF-8, no DTD, no entity, no network
             ├─ SignatureVerifier ─▶ the configured certificates only
             ├─ AssertionDecrypter ─▶ RSA-OAEP + AES-GCM
             ├─ the profile rules ─▶ destination, issuer, status, bearer, time, audience
             └─ ReplayCache ─▶ Login
kariricode/exception ^2.1.13   family bases · SAML 4800–4899
```

The package reads strings — the form field, the raw query string — so it
works with any framework; the application starts its own session from the
`Login`.

## Errors

Codes come from block 4800–4899, which `CODE-BLOCKS.md` of
`kariricode/exception` registers for kariricode/saml under the prefix SAML.
`$e->errorCode` is the `SamlCode` case and `getCode()` its integer.
Messages start with `[SAML_48xx]` and name the rule that failed; a value
they take from the message — an issuer, a destination, an algorithm — is
quoted and escaped. Log them; show the user a page of your own. Every
exception implements `SamlException` and extends the kariricode/exception
base of its family ([ADR-006](docs/adr/ADR-006-exceptions-and-the-saml-code-block.md)):
`MessageRejectedException` (Protocol) for a message that cannot be read,
`SignatureRejectedException` and `LoginRejectedException` (Unauthenticated)
for what cannot be trusted, and `SamlConfigurationException`
(Configuration) for a setting.

| Code | `SamlCode` case | Meaning |
|---|---|---|
| SAML_4800 | `EmptyMessage` | the message is empty |
| SAML_4801 | `MessageTooLarge` | larger than `maxMessageBytes` |
| SAML_4802 | `MalformedXml` | not well-formed XML |
| SAML_4803 | `DocumentTypeDeclaration` | a DOCTYPE or an ENTITY |
| SAML_4804 | `UnexpectedEncoding` | not UTF-8, or not starting with `<` |
| SAML_4805 | `UnexpectedElement` | an element the schema does not put there, or a missing one |
| SAML_4806 | `MissingAttribute` | a required attribute absent or empty |
| SAML_4807 | `InvalidEncoding` | base64 or DEFLATE that does not decode |
| SAML_4808 | `BindingParameter` | a binding parameter missing, repeated or not matching |
| SAML_4809 | `RelayStateTooLong` | RelayState over 80 bytes |
| SAML_4810 | `UnsupportedVersion` | not SAML 2.0 |
| SAML_4811 | `InvalidTimestamp` | an instant that is not UTC `xs:dateTime` |
| SAML_4820 | `SignatureMissing` | an element that must be signed is not |
| SAML_4821 | `SignatureInvalid` | no configured certificate verifies the signature |
| SAML_4822 | `DigestMismatch` | the element changed after it was signed |
| SAML_4823 | `AlgorithmNotAllowed` | an algorithm or transform outside the allowlist |
| SAML_4824 | `ReferenceMismatch` | the signature references something else |
| SAML_4825 | `DuplicateId` | the ID appears twice |
| SAML_4826 | `MalformedSignature` | the signature's structure |
| SAML_4827 | `DecryptionFailed` | the encrypted assertion cannot be decrypted |
| SAML_4828 | `EncryptionRequired` | a plain assertion when encryption is required |
| SAML_4850 | `StatusNotSuccess` | the identity provider did not succeed; `$e->statusCodes` |
| SAML_4851 | `IssuerMismatch` | another issuer |
| SAML_4852 | `DestinationMismatch` | sent to another endpoint, or signed without Destination |
| SAML_4853 | `InResponseToMismatch` | answers another request, or none |
| SAML_4854 | `UnsolicitedResponse` | answers no request, and that is not allowed |
| SAML_4855 | `AssertionCount` | not exactly one assertion in the document |
| SAML_4856 | `NotYetValid` | before `NotBefore` |
| SAML_4857 | `Expired` | at or after `NotOnOrAfter` |
| SAML_4858 | `AudienceMismatch` | not addressed to this service provider |
| SAML_4859 | `NoBearerConfirmation` | no bearer confirmation holds |
| SAML_4860 | `Replayed` | the assertion was already used |
| SAML_4861 | `NoAuthnStatement` | no authentication statement |
| SAML_4862 | `UnknownCondition` | a condition the service provider cannot evaluate |
| SAML_4863 | `MissingSubject` | no usable `saml:NameID` |
| SAML_4880 | `InvalidSetting` | a setting out of its rules |
| SAML_4881 | `InvalidCertificate` | a certificate that is not X.509 or has a weak key |
| SAML_4882 | `InvalidPrivateKey` | a private key that cannot be read or is weak |
| SAML_4883 | `InvalidMetadata` | metadata that describes no usable identity provider |

```php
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
}
```

## Conformance

This revision declares KaririCode Specification 4.6.0, ARFA 1.3 level 1 and
ASVS 5.0 level 2 (`composer.json`, `extra.kariricode`). Its quality record,
measured on the CI run of the revision, is
[QD-V460-COMPLIANCE](docs/quality/QD-V460-COMPLIANCE.md).

| Standard | Declared in `composer.json` |
|---|---|
| KaririCode Specification | 4.6.0 |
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

The 30 `@api` types are covered: within 1.x, a release does not remove or
rename a type, a public method, a public property, a constant or an enum
case, and does not change a signature in a way that breaks a caller
(KaririCode Specification 4.6 §32.3). The promise also covers the codes of
`SamlCode` and the defaults of `SecurityPolicy`, which a release may only
make stricter in a major version. Message texts are not part of it; the 19
types of `Core\Binding`, `Core\Message`, `Core\Xml` and the helpers of
`Core` are `@internal`.

## Development

The tools come from [KaririCode Devkit](https://github.com/KaririCode-PHP/devkit)
(`kcode`): `devkit.php` pins them, `devkit.lock` locks what they install,
and they run the configs committed at the root; `require-dev` is empty.
Install kcode 1.8.0 once, on PHP 8.4, then:

```bash
composer install    # the runtime, from composer.lock
kcode init          # the toolchain pinned in devkit.php, into .kcode/
composer check      # every gate CI runs, in order
composer security   # validate, audit of both locks, secret scan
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
| `security` | `composer audit` of both locks, `kcode secret:scan` | advisories and secrets |
| `sbom` | `kcode sbom` | a CycloneDX 1.5 SBOM |
| `assure` | `kcode assure` | the gates of `check` and the dependency audit, as one decision |

The tests make their keys at run time; the repository holds certificates
and signed fixtures only. `kcode docs:examples:run` runs the PHP examples
of this README with the demo identity provider of `tests/Documentation`.

## Documentation

- [SPEC-001: kariricode/saml 1.0.0](docs/spec/SPEC-001-saml.md)
- [Architecture decision records](docs/adr) (6)
- [QD-V460-COMPLIANCE: kariricode/saml](docs/quality/QD-V460-COMPLIANCE.md)
- [KaririCode\Saml — Documentation](docs/README.md)

## Security

Everything the browser carries is attacker-controlled: the response, the
relay state, the query of a logout. The package parses it within a size
limit and without a document type, verifies signatures with the keys you
configured over exactly the element it then reads, decrypts without
telling one failure from another, and applies the profile's rules before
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
