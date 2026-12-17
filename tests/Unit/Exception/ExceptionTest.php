<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Unit\Exception;

use KaririCode\Exception\ErrorCode;
use KaririCode\Saml\Enum\Binding;
use KaririCode\Saml\Enum\BlockCipher;
use KaririCode\Saml\Enum\DigestAlgorithm;
use KaririCode\Saml\Enum\KeyTransport;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\Exception\LoginRejectedException;
use KaririCode\Saml\Exception\MessageRejectedException;
use KaririCode\Saml\Exception\SamlCode;
use KaririCode\Saml\Exception\SamlConfigurationException;
use KaririCode\Saml\Exception\SamlException;
use KaririCode\Saml\Exception\SignatureRejectedException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(SamlCode::class)]
#[CoversClass(MessageRejectedException::class)]
#[CoversClass(SignatureRejectedException::class)]
#[CoversClass(LoginRejectedException::class)]
#[CoversClass(SamlConfigurationException::class)]
#[CoversClass(Binding::class)]
#[CoversClass(BlockCipher::class)]
#[CoversClass(DigestAlgorithm::class)]
#[CoversClass(SignatureAlgorithm::class)]
final class ExceptionTest extends TestCase
{
    #[Test]
    public function theCodesAreTheSamlBlock(): void
    {
        self::assertSame('SAML', SamlCode::prefix());
        self::assertSame([4800, 4899], [SamlCode::block()->first, SamlCode::block()->last]);
        self::assertInstanceOf(ErrorCode::class, SamlCode::Replayed);

        foreach (SamlCode::cases() as $code) {
            self::assertGreaterThanOrEqual(4800, $code->value);
            self::assertLessThanOrEqual(4899, $code->value);
        }

        self::assertCount(\count(SamlCode::cases()), array_unique(array_map(static fn(SamlCode $code): int => $code->value, SamlCode::cases())));
    }

    #[Test]
    public function everyRefusalNamesItsRuleAndQuotesWhatItRepeats(): void
    {
        $refusals = [
            [MessageRejectedException::empty(), '[SAML_4800] The SAML message is empty.'],
            [MessageRejectedException::tooLarge(4096), '[SAML_4801] The SAML message is larger than 4096 bytes.'],
            [MessageRejectedException::malformed('bad'), '[SAML_4802] The SAML message is not well-formed XML: bad.'],
            [MessageRejectedException::documentType(), '[SAML_4803] The SAML message carries a document type declaration; SAML messages never do.'],
            [MessageRejectedException::encoding(), '[SAML_4804] The SAML message must be UTF-8 and start with "<".'],
            [MessageRejectedException::unexpectedElement('saml:A', 'b"c'), '[SAML_4805] Expected "saml:A", found "b\\"c".'],
            [MessageRejectedException::missingElement('Issuer', 'samlp:Response'), '[SAML_4805] "samlp:Response" must contain exactly one "Issuer".'],
            [MessageRejectedException::missingAttribute('ID', 'saml:Assertion'), '[SAML_4806] "saml:Assertion" must carry the attribute "ID".'],
            [MessageRejectedException::invalidEncoding('SAMLResponse'), '[SAML_4807] The SAMLResponse is not valid in its encoding.'],
            [MessageRejectedException::bindingParameter('RelayState', 'is given more than once'), '[SAML_4808] The parameter "RelayState" is given more than once.'],
            [MessageRejectedException::relayStateTooLong(), '[SAML_4809] RelayState must not exceed 80 bytes (SAML bindings §3.4.3).'],
            [MessageRejectedException::unsupportedVersion('saml:Assertion', '1.1'), '[SAML_4810] "saml:Assertion" has Version "1.1"; only "2.0" is read.'],
            [MessageRejectedException::invalidTimestamp('NotBefore', 'soon'), '[SAML_4811] "NotBefore" is not a UTC dateTime: "soon".'],
            [SignatureRejectedException::missing('saml:Assertion'), '[SAML_4820] "saml:Assertion" must be signed by the identity provider.'],
            [SignatureRejectedException::invalid(), '[SAML_4821] The signature does not verify with any configured certificate of the identity provider.'],
            [SignatureRejectedException::digestMismatch(), '[SAML_4822] The signed element changed after it was signed: its digest does not match.'],
            [SignatureRejectedException::algorithmNotAllowed('digest algorithm', 'urn:x'), '[SAML_4823] The digest algorithm "urn:x" is not allowed.'],
            [SignatureRejectedException::referenceMismatch(), '[SAML_4824] The signature must reference the element that carries it, and nothing else.'],
            [SignatureRejectedException::duplicateId('_a'), '[SAML_4825] The ID "_a" appears on more than one element.'],
            [SignatureRejectedException::malformed('why'), '[SAML_4826] The signature is malformed: why.'],
            [SignatureRejectedException::decryptionFailed(), '[SAML_4827] The encrypted assertion could not be decrypted.'],
            [SignatureRejectedException::encryptionRequired(), '[SAML_4828] The assertion must be encrypted for this service provider.'],
            [LoginRejectedException::status(['urn:a', 'urn:b'], 'Wrong'), '[SAML_4850] The identity provider answered "urn:a" / "urn:b": "Wrong".'],
            [LoginRejectedException::status(['urn:a'], null), '[SAML_4850] The identity provider answered "urn:a".'],
            [LoginRejectedException::issuer('https://idp', 'https://evil'), '[SAML_4851] The issuer is "https://evil", not the identity provider "https://idp".'],
            [LoginRejectedException::destination('https://acs', 'https://other'), '[SAML_4852] The message was sent to "https://other" but arrived at "https://acs".'],
            [LoginRejectedException::missingDestination(), '[SAML_4852] A signed message must name its Destination (SAML bindings §3.5.5.2).'],
            [LoginRejectedException::inResponseTo('_r', '_x'), '[SAML_4853] The message answers "_x"; the pending request is "_r".'],
            [LoginRejectedException::inResponseTo('_r', null), '[SAML_4853] The message answers no request; the pending request is "_r".'],
            [LoginRejectedException::unsolicited(), '[SAML_4854] The response answers no request of this service provider, and unsolicited responses are not accepted.'],
            [LoginRejectedException::solicited('_x'), '[SAML_4853] The response answers the request "_x", but no request is pending.'],
            [LoginRejectedException::assertionCount(2), '[SAML_4855] The response must carry exactly one assertion; it carries 2.'],
            [LoginRejectedException::notYetValid('saml:Conditions'), '[SAML_4856] "saml:Conditions" is not valid yet.'],
            [LoginRejectedException::expired('saml:Conditions'), '[SAML_4857] "saml:Conditions" is no longer valid.'],
            [LoginRejectedException::audience('https://sp'), '[SAML_4858] The assertion is not addressed to this service provider "https://sp".'],
            [LoginRejectedException::noBearerConfirmation('it expired'), '[SAML_4859] No bearer subject confirmation holds: it expired.'],
            [LoginRejectedException::replayed('_a'), '[SAML_4860] The assertion "_a" was already used.'],
            [LoginRejectedException::noAuthnStatement(), '[SAML_4861] The assertion carries no authentication statement.'],
            [LoginRejectedException::unknownCondition('saml:Condition'), '[SAML_4862] The condition "saml:Condition" is not one this service provider can evaluate.'],
            [LoginRejectedException::missingSubject('why'), '[SAML_4863] The assertion names no subject: why.'],
            [SamlConfigurationException::invalidSetting('clockSkew', 'must be between 0 and 300 seconds'), '[SAML_4880] The setting "clockSkew" must be between 0 and 300 seconds.'],
            [SamlConfigurationException::invalidCertificate('why'), '[SAML_4881] The certificate cannot be used: why.'],
            [SamlConfigurationException::invalidPrivateKey('why'), '[SAML_4882] The private key cannot be used: why.'],
            [SamlConfigurationException::invalidMetadata('why'), '[SAML_4883] The metadata cannot be used: why.'],
        ];

        foreach ($refusals as [$exception, $message]) {
            self::assertInstanceOf(SamlException::class, $exception);
            self::assertSame($message, $exception->getMessage());
            self::assertSame('[SAML_' . $exception->errorCode->value . ']', substr($message, 0, 11));
        }

        self::assertCount(\count(SamlCode::cases()), array_unique(array_map(static fn(array $refusal): int => $refusal[0]->getCode(), $refusals)), 'every code has a named constructor');
        self::assertSame([], LoginRejectedException::issuer('a', 'b')->statusCodes);
        self::assertSame(['urn:a', 'urn:b'], LoginRejectedException::status(['urn:a', 'urn:b'], 'm')->statusCodes);
    }

    #[Test]
    public function theAlgorithmsMapToTheirPrimitives(): void
    {
        self::assertSame(['sha256', 'sha512', 'sha256', 'sha512'], array_map(static fn(SignatureAlgorithm $algorithm): string => $algorithm->hash(), SignatureAlgorithm::cases()));
        self::assertSame([false, false, true, true], array_map(static fn(SignatureAlgorithm $algorithm): bool => $algorithm->isEcdsa(), SignatureAlgorithm::cases()));
        self::assertSame(['sha256', 'sha512'], array_map(static fn(DigestAlgorithm $digest): string => $digest->hash(), DigestAlgorithm::cases()));
        self::assertSame([16, 24, 32, 16, 24, 32], array_map(static fn(BlockCipher $cipher): int => $cipher->keyLength(), BlockCipher::cases()));
        self::assertSame(['aes-128-gcm', 'aes-192-gcm', 'aes-256-gcm', 'aes-128-cbc', 'aes-192-cbc', 'aes-256-cbc'], array_map(static fn(BlockCipher $cipher): string => $cipher->openssl(), BlockCipher::cases()));
        self::assertSame([true, true, true, false, false, false], array_map(static fn(BlockCipher $cipher): bool => $cipher->isGcm(), BlockCipher::cases()));
        self::assertSame(2, \count(KeyTransport::cases()));
        self::assertSame('urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST', Binding::HttpPost->value);

        foreach (BlockCipher::cases() as $cipher) {
            self::assertContains($cipher->openssl(), openssl_get_cipher_methods());
        }
    }
}
