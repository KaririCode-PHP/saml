<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Unit\Exception;

use KaririCode\Saml\Exception\AlgorithmNotAllowedException;
use KaririCode\Saml\Exception\AssertionCountException;
use KaririCode\Saml\Exception\AssertionReplayedException;
use KaririCode\Saml\Exception\AudienceMismatchException;
use KaririCode\Saml\Exception\BindingParameterException;
use KaririCode\Saml\Exception\DecryptionFailedException;
use KaririCode\Saml\Exception\DestinationMismatchException;
use KaririCode\Saml\Exception\DigestMismatchException;
use KaririCode\Saml\Exception\DocumentTypeDeclarationException;
use KaririCode\Saml\Exception\DuplicateIdException;
use KaririCode\Saml\Exception\EmptyMessageException;
use KaririCode\Saml\Exception\EncryptionRequiredException;
use KaririCode\Saml\Exception\ExpiredException;
use KaririCode\Saml\Exception\InResponseToMismatchException;
use KaririCode\Saml\Exception\InvalidCertificateException;
use KaririCode\Saml\Exception\InvalidEncodingException;
use KaririCode\Saml\Exception\InvalidMetadataException;
use KaririCode\Saml\Exception\InvalidPrivateKeyException;
use KaririCode\Saml\Exception\InvalidSettingException;
use KaririCode\Saml\Exception\InvalidTimestampException;
use KaririCode\Saml\Exception\IssuerMismatchException;
use KaririCode\Saml\Exception\MalformedSignatureException;
use KaririCode\Saml\Exception\MalformedXmlException;
use KaririCode\Saml\Exception\MessageTooLargeException;
use KaririCode\Saml\Exception\MissingAttributeException;
use KaririCode\Saml\Exception\MissingSubjectException;
use KaririCode\Saml\Exception\NoAuthnStatementException;
use KaririCode\Saml\Exception\NoBearerConfirmationException;
use KaririCode\Saml\Exception\NotYetValidException;
use KaririCode\Saml\Exception\ReferenceMismatchException;
use KaririCode\Saml\Exception\RelayStateTooLongException;
use KaririCode\Saml\Exception\SamlCode;
use KaririCode\Saml\Exception\SamlException;
use KaririCode\Saml\Exception\SignatureInvalidException;
use KaririCode\Saml\Exception\SignatureMissingException;
use KaririCode\Saml\Exception\StatusNotSuccessException;
use KaririCode\Saml\Exception\UnexpectedElementException;
use KaririCode\Saml\Exception\UnexpectedEncodingException;
use KaririCode\Saml\Exception\UnknownConditionException;
use KaririCode\Saml\Exception\UnsolicitedResponseException;
use KaririCode\Saml\Exception\UnsupportedVersionException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use ReflectionClass;
use ReflectionMethod;

/**
 * Every named constructor of every failure (ADR-007): the code it carries,
 * the message it writes, the data it keeps and the refusal it keeps behind
 * it. The arguments are distinct, so a datum written to the wrong property,
 * or not written, fails its case; the messages are the fixed texts of the
 * rules, with the limits and the names SAML gives.
 */
#[CoversClass(AlgorithmNotAllowedException::class)]
#[CoversClass(AssertionCountException::class)]
#[CoversClass(AssertionReplayedException::class)]
#[CoversClass(AudienceMismatchException::class)]
#[CoversClass(BindingParameterException::class)]
#[CoversClass(DecryptionFailedException::class)]
#[CoversClass(DestinationMismatchException::class)]
#[CoversClass(DigestMismatchException::class)]
#[CoversClass(DocumentTypeDeclarationException::class)]
#[CoversClass(DuplicateIdException::class)]
#[CoversClass(EmptyMessageException::class)]
#[CoversClass(EncryptionRequiredException::class)]
#[CoversClass(ExpiredException::class)]
#[CoversClass(InResponseToMismatchException::class)]
#[CoversClass(InvalidCertificateException::class)]
#[CoversClass(InvalidEncodingException::class)]
#[CoversClass(InvalidMetadataException::class)]
#[CoversClass(InvalidPrivateKeyException::class)]
#[CoversClass(InvalidSettingException::class)]
#[CoversClass(InvalidTimestampException::class)]
#[CoversClass(IssuerMismatchException::class)]
#[CoversClass(MalformedSignatureException::class)]
#[CoversClass(MalformedXmlException::class)]
#[CoversClass(MessageTooLargeException::class)]
#[CoversClass(MissingAttributeException::class)]
#[CoversClass(MissingSubjectException::class)]
#[CoversClass(NoAuthnStatementException::class)]
#[CoversClass(NoBearerConfirmationException::class)]
#[CoversClass(NotYetValidException::class)]
#[CoversClass(ReferenceMismatchException::class)]
#[CoversClass(RelayStateTooLongException::class)]
#[CoversClass(SignatureInvalidException::class)]
#[CoversClass(SignatureMissingException::class)]
#[CoversClass(StatusNotSuccessException::class)]
#[CoversClass(UnexpectedElementException::class)]
#[CoversClass(UnexpectedEncodingException::class)]
#[CoversClass(UnknownConditionException::class)]
#[CoversClass(UnsolicitedResponseException::class)]
#[CoversClass(UnsupportedVersionException::class)]
final class NamedConstructorsTest extends TestCase
{
    /** @return array<string, array{\Closure(): SamlException, SamlCode, string, array<string, mixed>, bool}> */
    public static function namedConstructors(): array
    {
        return [
            'EmptyMessageException::noContent' => [
                static fn(): SamlException => EmptyMessageException::noContent(),
                SamlCode::EmptyMessage,
                '[SAML_4800] The SAML message is empty.',
                [],
                false,
            ],
            'MessageTooLargeException::beyond' => [
                static fn(): SamlException => MessageTooLargeException::beyond(limit: 17),
                SamlCode::MessageTooLarge,
                '[SAML_4801] The SAML message is larger than 17 bytes.',
                ['limit' => 17],
                false,
            ],
            'MalformedXmlException::notWellFormed' => [
                static fn(): SamlException => MalformedXmlException::notWellFormed(libxmlCode: 17, libxmlLine: 24),
                SamlCode::MalformedXml,
                '[SAML_4802] The SAML message is not well-formed XML.',
                ['libxmlCode' => 17, 'libxmlLine' => 24],
                false,
            ],
            'DocumentTypeDeclarationException::declared' => [
                static fn(): SamlException => DocumentTypeDeclarationException::declared(),
                SamlCode::DocumentTypeDeclaration,
                '[SAML_4803] The SAML message carries a document type declaration; SAML messages never do.',
                [],
                false,
            ],
            'UnexpectedEncodingException::notUtf8Markup' => [
                static fn(): SamlException => UnexpectedEncodingException::notUtf8Markup(),
                SamlCode::UnexpectedEncoding,
                '[SAML_4804] The SAML message must be UTF-8 and start with "<".',
                [],
                false,
            ],
            'UnexpectedEncodingException::otherEncodingDeclared' => [
                static fn(): SamlException => UnexpectedEncodingException::otherEncodingDeclared(),
                SamlCode::UnexpectedEncoding,
                '[SAML_4804] The SAML message must declare no encoding other than UTF-8.',
                [],
                false,
            ],
            'UnexpectedElementException::notExactlyOne' => [
                static fn(): SamlException => UnexpectedElementException::notExactlyOne(element: 'element-notExactlyOne', parent: 'parent-notExactlyOne'),
                SamlCode::UnexpectedElement,
                '[SAML_4805] "parent-notExactlyOne" must contain exactly one "element-notExactlyOne".',
                ['element' => 'element-notExactlyOne', 'parent' => 'parent-notExactlyOne'],
                false,
            ],
            'UnexpectedElementException::notTheMessage' => [
                static fn(): SamlException => UnexpectedElementException::notTheMessage(element: 'element-notTheMessage', found: 'found-notTheMessage'),
                SamlCode::UnexpectedElement,
                '[SAML_4805] The SAML message must be "element-notTheMessage", and it is another element.',
                ['element' => 'element-notTheMessage', 'found' => 'found-notTheMessage'],
                false,
            ],
            'UnexpectedElementException::textExpected' => [
                static fn(): SamlException => UnexpectedElementException::textExpected(element: 'element-textExpected', found: 'found-textExpected'),
                SamlCode::UnexpectedElement,
                '[SAML_4805] "element-textExpected" must hold text, and it holds an element.',
                ['element' => 'element-textExpected', 'found' => 'found-textExpected'],
                false,
            ],
            'MissingAttributeException::on' => [
                static fn(): SamlException => MissingAttributeException::on(attribute: 'attribute-on', element: 'element-on'),
                SamlCode::MissingAttribute,
                '[SAML_4806] "element-on" must carry the attribute "attribute-on".',
                ['attribute' => 'attribute-on', 'element' => 'element-on'],
                false,
            ],
            'InvalidEncodingException::of' => [
                static fn(): SamlException => InvalidEncodingException::of(field: 'field-of'),
                SamlCode::InvalidEncoding,
                '[SAML_4807] The "field-of" is not valid in its encoding.',
                ['field' => 'field-of'],
                false,
            ],
            'BindingParameterException::missing' => [
                static fn(): SamlException => BindingParameterException::missing(parameter: 'parameter-missing'),
                SamlCode::BindingParameter,
                '[SAML_4808] The parameter "parameter-missing" is missing.',
                ['parameter' => 'parameter-missing'],
                false,
            ],
            'BindingParameterException::repeated' => [
                static fn(): SamlException => BindingParameterException::repeated(parameter: 'parameter-repeated'),
                SamlCode::BindingParameter,
                '[SAML_4808] The parameter "parameter-repeated" is given more than once.',
                ['parameter' => 'parameter-repeated'],
                false,
            ],
            'BindingParameterException::relayStateMismatch' => [
                static fn(): SamlException => BindingParameterException::relayStateMismatch(),
                SamlCode::BindingParameter,
                '[SAML_4808] The parameter "RelayState" does not match the pending request.',
                ['parameter' => 'RelayState'],
                false,
            ],
            'RelayStateTooLongException::beyond80Bytes' => [
                static fn(): SamlException => RelayStateTooLongException::beyond80Bytes(),
                SamlCode::RelayStateTooLong,
                '[SAML_4809] RelayState must not exceed 80 bytes (SAML bindings §3.4.3).',
                [],
                false,
            ],
            'UnsupportedVersionException::notSaml20' => [
                static fn(): SamlException => UnsupportedVersionException::notSaml20(element: 'element-notSaml20', version: 'version-notSaml20'),
                SamlCode::UnsupportedVersion,
                '[SAML_4810] "element-notSaml20" has a Version other than "2.0"; only SAML 2.0 is read.',
                ['element' => 'element-notSaml20', 'version' => 'version-notSaml20'],
                false,
            ],
            'InvalidTimestampException::notUtcDateTime' => [
                static fn(): SamlException => InvalidTimestampException::notUtcDateTime(attribute: 'attribute-notUtcDateTime', value: 'value-notUtcDateTime'),
                SamlCode::InvalidTimestamp,
                '[SAML_4811] "attribute-notUtcDateTime" is not a dateTime in UTC.',
                ['attribute' => 'attribute-notUtcDateTime', 'value' => 'value-notUtcDateTime'],
                false,
            ],
            'InvalidTimestampException::noSuchDate' => [
                static fn(): SamlException => InvalidTimestampException::noSuchDate(attribute: 'attribute-noSuchDate', value: 'value-noSuchDate'),
                SamlCode::InvalidTimestamp,
                '[SAML_4811] "attribute-noSuchDate" names a date that does not exist.',
                ['attribute' => 'attribute-noSuchDate', 'value' => 'value-noSuchDate'],
                false,
            ],
            'SignatureMissingException::on' => [
                static fn(): SamlException => SignatureMissingException::on(element: 'element-on'),
                SamlCode::SignatureMissing,
                '[SAML_4820] "element-on" must be signed by the identity provider.',
                ['element' => 'element-on'],
                false,
            ],
            'SignatureInvalidException::noCertificateVerifies' => [
                static fn(): SamlException => SignatureInvalidException::noCertificateVerifies(),
                SamlCode::SignatureInvalid,
                '[SAML_4821] The signature does not verify with any configured certificate of the identity provider.',
                [],
                false,
            ],
            'DigestMismatchException::changedAfterSigning' => [
                static fn(): SamlException => DigestMismatchException::changedAfterSigning(),
                SamlCode::DigestMismatch,
                '[SAML_4822] The signed element changed after it was signed: its digest does not match.',
                [],
                false,
            ],
            'AlgorithmNotAllowedException::signatureAlgorithm' => [
                static fn(): SamlException => AlgorithmNotAllowedException::signatureAlgorithm(algorithm: 'algorithm-signatureAlgorithm'),
                SamlCode::AlgorithmNotAllowed,
                '[SAML_4823] The signature algorithm of the message is not allowed.',
                ['algorithm' => 'algorithm-signatureAlgorithm'],
                false,
            ],
            'AlgorithmNotAllowedException::digestAlgorithm' => [
                static fn(): SamlException => AlgorithmNotAllowedException::digestAlgorithm(algorithm: 'algorithm-digestAlgorithm'),
                SamlCode::AlgorithmNotAllowed,
                '[SAML_4823] The digest algorithm of the message is not allowed.',
                ['algorithm' => 'algorithm-digestAlgorithm'],
                false,
            ],
            'AlgorithmNotAllowedException::canonicalization' => [
                static fn(): SamlException => AlgorithmNotAllowedException::canonicalization(algorithm: 'algorithm-canonicalization'),
                SamlCode::AlgorithmNotAllowed,
                '[SAML_4823] The canonicalization of the message is not allowed.',
                ['algorithm' => 'algorithm-canonicalization'],
                false,
            ],
            'AlgorithmNotAllowedException::transformChain' => [
                static fn(): SamlException => AlgorithmNotAllowedException::transformChain(algorithm: 'algorithm-transformChain'),
                SamlCode::AlgorithmNotAllowed,
                '[SAML_4823] The transform chain of the message is not allowed.',
                ['algorithm' => 'algorithm-transformChain'],
                false,
            ],
            'AlgorithmNotAllowedException::encryptedDataType' => [
                static fn(): SamlException => AlgorithmNotAllowedException::encryptedDataType(algorithm: 'algorithm-encryptedDataType'),
                SamlCode::AlgorithmNotAllowed,
                '[SAML_4823] The type of encrypted data of the message is not allowed.',
                ['algorithm' => 'algorithm-encryptedDataType'],
                false,
            ],
            'AlgorithmNotAllowedException::encryptionAlgorithm' => [
                static fn(): SamlException => AlgorithmNotAllowedException::encryptionAlgorithm(algorithm: 'algorithm-encryptionAlgorithm'),
                SamlCode::AlgorithmNotAllowed,
                '[SAML_4823] The encryption algorithm of the message is not allowed.',
                ['algorithm' => 'algorithm-encryptionAlgorithm'],
                false,
            ],
            'AlgorithmNotAllowedException::keyTransport' => [
                static fn(): SamlException => AlgorithmNotAllowedException::keyTransport(algorithm: 'algorithm-keyTransport'),
                SamlCode::AlgorithmNotAllowed,
                '[SAML_4823] The key transport of the message is not allowed.',
                ['algorithm' => 'algorithm-keyTransport'],
                false,
            ],
            'ReferenceMismatchException::notTheSignedElement' => [
                static fn(): SamlException => ReferenceMismatchException::notTheSignedElement(),
                SamlCode::ReferenceMismatch,
                '[SAML_4824] The signature must reference the element that carries it, and nothing else.',
                [],
                false,
            ],
            'DuplicateIdException::onSeveralElements' => [
                static fn(): SamlException => DuplicateIdException::onSeveralElements(id: 'id-onSeveralElements'),
                SamlCode::DuplicateId,
                '[SAML_4825] An ID appears on more than one element.',
                ['id' => 'id-onSeveralElements'],
                false,
            ],
            'MalformedSignatureException::severalSignatures' => [
                static fn(): SamlException => MalformedSignatureException::severalSignatures(),
                SamlCode::MalformedSignature,
                '[SAML_4826] The signature is malformed: the element carries more than one signature.',
                [],
                false,
            ],
            'MalformedSignatureException::signatureChildren' => [
                static fn(): SamlException => MalformedSignatureException::signatureChildren(),
                SamlCode::MalformedSignature,
                '[SAML_4826] The signature is malformed: ds:Signature must hold ds:SignedInfo, ds:SignatureValue and at most ds:KeyInfo.',
                [],
                false,
            ],
            'MalformedSignatureException::signedInfoChildren' => [
                static fn(): SamlException => MalformedSignatureException::signedInfoChildren(),
                SamlCode::MalformedSignature,
                '[SAML_4826] The signature is malformed: ds:SignedInfo must hold one canonicalization method, one signature method and one reference.',
                [],
                false,
            ],
            'MalformedSignatureException::inclusiveNamespacesOnly' => [
                static fn(): SamlException => MalformedSignatureException::inclusiveNamespacesOnly(),
                SamlCode::MalformedSignature,
                '[SAML_4826] The signature is malformed: a canonicalization method holds only InclusiveNamespaces.',
                [],
                false,
            ],
            'MalformedSignatureException::tooManyPrefixes' => [
                static fn(): SamlException => MalformedSignatureException::tooManyPrefixes(16),
                SamlCode::MalformedSignature,
                '[SAML_4826] The signature is malformed: an InclusiveNamespaces names more than 16 prefixes.',
                [],
                false,
            ],
            'MalformedSignatureException::tooManyNamespaces' => [
                static fn(): SamlException => MalformedSignatureException::tooManyNamespaces(64),
                SamlCode::MalformedSignature,
                '[SAML_4826] The signature is malformed: an element has more than 64 namespace declarations between itself and the root.',
                [],
                false,
            ],
            'MalformedSignatureException::tooLong' => [
                static fn(): SamlException => MalformedSignatureException::tooLong('ds:SignedInfo', 8192),
                SamlCode::MalformedSignature,
                '[SAML_4826] The signature is malformed: ds:SignedInfo is longer than 8192 bytes.',
                [],
                false,
            ],
            'MalformedSignatureException::notBase64' => [
                static fn(): SamlException => MalformedSignatureException::notBase64(element: 'element-notBase64'),
                SamlCode::MalformedSignature,
                '[SAML_4826] The signature is malformed: element-notBase64 is not base64.',
                ['element' => 'element-notBase64'],
                false,
            ],
            'MalformedSignatureException::ecdsaLength' => [
                static fn(): SamlException => MalformedSignatureException::ecdsaLength(),
                SamlCode::MalformedSignature,
                '[SAML_4826] The signature is malformed: the ECDSA signature value has the wrong length.',
                [],
                false,
            ],
            'MalformedSignatureException::ecdsaNotDer' => [
                static fn(): SamlException => MalformedSignatureException::ecdsaNotDer(),
                SamlCode::MalformedSignature,
                '[SAML_4826] The signature is malformed: the ECDSA signature is not DER.',
                [],
                false,
            ],
            'DecryptionFailedException::couldNotDecrypt' => [
                static fn(): SamlException => DecryptionFailedException::couldNotDecrypt(),
                SamlCode::DecryptionFailed,
                '[SAML_4827] The encrypted assertion could not be decrypted.',
                [],
                false,
            ],
            'EncryptionRequiredException::inTheClear' => [
                static fn(): SamlException => EncryptionRequiredException::inTheClear(),
                SamlCode::EncryptionRequired,
                '[SAML_4828] The assertion must be encrypted for this service provider.',
                [],
                false,
            ],
            'StatusNotSuccessException::answered' => [
                static fn(): SamlException => StatusNotSuccessException::answered(statusCodes: ['statusCodes-one', 'statusCodes-two'], statusMessage: 'statusMessage-answered'),
                SamlCode::StatusNotSuccess,
                '[SAML_4850] The identity provider answered with a status other than Success.',
                ['statusCodes' => ['statusCodes-one', 'statusCodes-two'], 'statusMessage' => 'statusMessage-answered'],
                false,
            ],
            'IssuerMismatchException::notTheIdentityProvider' => [
                static fn(): SamlException => IssuerMismatchException::notTheIdentityProvider(expected: 'expected-notTheIdentityProvider', found: 'found-notTheIdentityProvider'),
                SamlCode::IssuerMismatch,
                '[SAML_4851] The issuer is not the identity provider.',
                ['expected' => 'expected-notTheIdentityProvider', 'found' => 'found-notTheIdentityProvider'],
                false,
            ],
            'IssuerMismatchException::notAnEntity' => [
                static fn(): SamlException => IssuerMismatchException::notAnEntity(format: 'format-notAnEntity'),
                SamlCode::IssuerMismatch,
                '[SAML_4851] The issuer must be of the entity format.',
                ['format' => 'format-notAnEntity'],
                false,
            ],
            'DestinationMismatchException::elsewhere' => [
                static fn(): SamlException => DestinationMismatchException::elsewhere(expected: 'expected-elsewhere', found: 'found-elsewhere'),
                SamlCode::DestinationMismatch,
                '[SAML_4852] The message was sent to another destination than the endpoint it arrived at.',
                ['expected' => 'expected-elsewhere', 'found' => 'found-elsewhere'],
                false,
            ],
            'DestinationMismatchException::missing' => [
                static fn(): SamlException => DestinationMismatchException::missing(),
                SamlCode::DestinationMismatch,
                '[SAML_4852] A signed message must name its Destination (SAML bindings §3.5.5.2).',
                [],
                false,
            ],
            'InResponseToMismatchException::answersNoRequest' => [
                static fn(): SamlException => InResponseToMismatchException::answersNoRequest(expected: 'expected-answersNoRequest'),
                SamlCode::InResponseToMismatch,
                '[SAML_4853] The message answers no request, and a request is pending.',
                ['expected' => 'expected-answersNoRequest'],
                false,
            ],
            'InResponseToMismatchException::answersAnotherRequest' => [
                static fn(): SamlException => InResponseToMismatchException::answersAnotherRequest(expected: 'expected-answersAnotherRequest', found: 'found-answersAnotherRequest'),
                SamlCode::InResponseToMismatch,
                '[SAML_4853] The message answers another request than the pending one.',
                ['expected' => 'expected-answersAnotherRequest', 'found' => 'found-answersAnotherRequest'],
                false,
            ],
            'InResponseToMismatchException::noPendingRequest' => [
                static fn(): SamlException => InResponseToMismatchException::noPendingRequest(found: 'found-noPendingRequest'),
                SamlCode::InResponseToMismatch,
                '[SAML_4853] The response answers a request, and no request is pending.',
                ['found' => 'found-noPendingRequest'],
                false,
            ],
            'UnsolicitedResponseException::notAccepted' => [
                static fn(): SamlException => UnsolicitedResponseException::notAccepted(),
                SamlCode::UnsolicitedResponse,
                '[SAML_4854] The response answers no request of this service provider, and unsolicited responses are not accepted.',
                [],
                false,
            ],
            'AssertionCountException::notOne' => [
                static fn(): SamlException => AssertionCountException::notOne(count: 17),
                SamlCode::AssertionCount,
                '[SAML_4855] The response must carry exactly one assertion.',
                ['count' => 17],
                false,
            ],
            'NotYetValidException::element' => [
                static fn(): SamlException => NotYetValidException::element(element: 'element-element'),
                SamlCode::NotYetValid,
                '[SAML_4856] "element-element" is not valid yet.',
                ['element' => 'element-element'],
                false,
            ],
            'ExpiredException::element' => [
                static fn(): SamlException => ExpiredException::element(element: 'element-element'),
                SamlCode::Expired,
                '[SAML_4857] "element-element" is no longer valid.',
                ['element' => 'element-element'],
                false,
            ],
            'AudienceMismatchException::otherAudience' => [
                static fn(): SamlException => AudienceMismatchException::otherAudience(entityId: 'entityId-otherAudience'),
                SamlCode::AudienceMismatch,
                '[SAML_4858] The assertion is not addressed to this service provider.',
                ['entityId' => 'entityId-otherAudience'],
                false,
            ],
            'AudienceMismatchException::noAudienceRestriction' => [
                static fn(): SamlException => AudienceMismatchException::noAudienceRestriction(entityId: 'entityId-noAudienceRestriction'),
                SamlCode::AudienceMismatch,
                '[SAML_4858] The assertion names no audience; it must be addressed to this service provider.',
                ['entityId' => 'entityId-noAudienceRestriction'],
                false,
            ],
            'NoBearerConfirmationException::none' => [
                static fn(): SamlException => NoBearerConfirmationException::none(),
                SamlCode::NoBearerConfirmation,
                '[SAML_4859] No bearer subject confirmation holds: the subject has no bearer confirmation.',
                [],
                false,
            ],
            'NoBearerConfirmationException::noData' => [
                static fn(): SamlException => NoBearerConfirmationException::noData(),
                SamlCode::NoBearerConfirmation,
                '[SAML_4859] No bearer subject confirmation holds: the bearer confirmation has no data.',
                [],
                false,
            ],
            'NoBearerConfirmationException::otherRecipient' => [
                static fn(): SamlException => NoBearerConfirmationException::otherRecipient(),
                SamlCode::NoBearerConfirmation,
                '[SAML_4859] No bearer subject confirmation holds: its Recipient is not this assertion consumer service.',
                [],
                false,
            ],
            'NoBearerConfirmationException::noNotOnOrAfter' => [
                static fn(): SamlException => NoBearerConfirmationException::noNotOnOrAfter(),
                SamlCode::NoBearerConfirmation,
                '[SAML_4859] No bearer subject confirmation holds: it carries no NotOnOrAfter.',
                [],
                false,
            ],
            'NoBearerConfirmationException::carriesNotBefore' => [
                static fn(): SamlException => NoBearerConfirmationException::carriesNotBefore(),
                SamlCode::NoBearerConfirmation,
                '[SAML_4859] No bearer subject confirmation holds: it carries NotBefore, which a bearer confirmation must not.',
                [],
                false,
            ],
            'NoBearerConfirmationException::expired' => [
                static fn(): SamlException => NoBearerConfirmationException::expired(),
                SamlCode::NoBearerConfirmation,
                '[SAML_4859] No bearer subject confirmation holds: it expired.',
                [],
                false,
            ],
            'NoBearerConfirmationException::otherRequest' => [
                static fn(): SamlException => NoBearerConfirmationException::otherRequest(),
                SamlCode::NoBearerConfirmation,
                '[SAML_4859] No bearer subject confirmation holds: it answers another request.',
                [],
                false,
            ],
            'AssertionReplayedException::alreadyUsed' => [
                static fn(): SamlException => AssertionReplayedException::alreadyUsed(id: 'id-alreadyUsed'),
                SamlCode::Replayed,
                '[SAML_4860] The assertion was already used.',
                ['id' => 'id-alreadyUsed'],
                false,
            ],
            'NoAuthnStatementException::none' => [
                static fn(): SamlException => NoAuthnStatementException::none(),
                SamlCode::NoAuthnStatement,
                '[SAML_4861] The assertion carries no authentication statement.',
                [],
                false,
            ],
            'UnknownConditionException::cannotEvaluate' => [
                static fn(): SamlException => UnknownConditionException::cannotEvaluate(condition: 'condition-cannotEvaluate'),
                SamlCode::UnknownCondition,
                '[SAML_4862] A condition of the assertion is not one this service provider can evaluate.',
                ['condition' => 'condition-cannotEvaluate'],
                false,
            ],
            'MissingSubjectException::otherIdentifier' => [
                static fn(): SamlException => MissingSubjectException::otherIdentifier(element: 'element-otherIdentifier'),
                SamlCode::MissingSubject,
                '[SAML_4863] The assertion names no subject: "element-otherIdentifier" is not read, only "saml:NameID".',
                ['element' => 'element-otherIdentifier'],
                false,
            ],
            'MissingSubjectException::noNameId' => [
                static fn(): SamlException => MissingSubjectException::noNameId(),
                SamlCode::MissingSubject,
                '[SAML_4863] The assertion names no subject: saml:Subject holds no saml:NameID.',
                [],
                false,
            ],
            'MissingSubjectException::emptyNameId' => [
                static fn(): SamlException => MissingSubjectException::emptyNameId(),
                SamlCode::MissingSubject,
                '[SAML_4863] The assertion names no subject: saml:NameID is empty.',
                [],
                false,
            ],
            'MissingSubjectException::logoutWithoutNameId' => [
                static fn(): SamlException => MissingSubjectException::logoutWithoutNameId(),
                SamlCode::MissingSubject,
                '[SAML_4863] The logout request names no subject: it holds no saml:NameID.',
                [],
                false,
            ],
            'InvalidSettingException::notAbsoluteUrl' => [
                static fn(): SamlException => InvalidSettingException::notAbsoluteUrl(setting: 'setting-notAbsoluteUrl'),
                SamlCode::InvalidSetting,
                '[SAML_4880] The setting "setting-notAbsoluteUrl" must be an absolute http or https URL.',
                ['setting' => 'setting-notAbsoluteUrl'],
                false,
            ],
            'InvalidSettingException::malformedEntityId' => [
                static fn(): SamlException => InvalidSettingException::malformedEntityId(),
                SamlCode::InvalidSetting,
                '[SAML_4880] The setting "entityId" must hold 1 to 1024 characters, without spaces or control characters.',
                ['setting' => 'entityId'],
                false,
            ],
            'InvalidSettingException::noSigningCertificates' => [
                static fn(): SamlException => InvalidSettingException::noSigningCertificates(),
                SamlCode::InvalidSetting,
                '[SAML_4880] The setting "signingCertificates" must be a non-empty list of Certificate.',
                ['setting' => 'signingCertificates'],
                false,
            ],
            'InvalidSettingException::signingCredentialRequired' => [
                static fn(): SamlException => InvalidSettingException::signingCredentialRequired(),
                SamlCode::InvalidSetting,
                '[SAML_4880] The setting "signingCredential" is required to sign requests and logout messages.',
                ['setting' => 'signingCredential'],
                false,
            ],
            'InvalidSettingException::requestAlgorithmOfAnotherKey' => [
                static fn(): SamlException => InvalidSettingException::requestAlgorithmOfAnotherKey(),
                SamlCode::InvalidSetting,
                '[SAML_4880] The setting "requestSignatureAlgorithm" must match the type of the signing key.',
                ['setting' => 'requestSignatureAlgorithm'],
                false,
            ],
            'InvalidSettingException::redirectNeedsRsa' => [
                static fn(): SamlException => InvalidSettingException::redirectNeedsRsa(),
                SamlCode::InvalidSetting,
                '[SAML_4880] The setting "requestSignatureAlgorithm" must be RSA for the HTTP-Redirect binding.',
                ['setting' => 'requestSignatureAlgorithm'],
                false,
            ],
            'InvalidSettingException::algorithmOfAnotherKey' => [
                static fn(): SamlException => InvalidSettingException::algorithmOfAnotherKey(),
                SamlCode::InvalidSetting,
                '[SAML_4880] The setting "signatureAlgorithm" must match the type of the private key.',
                ['setting' => 'signatureAlgorithm'],
                false,
            ],
            'InvalidSettingException::decryptionCredentialsNotCredentials' => [
                static fn(): SamlException => InvalidSettingException::decryptionCredentialsNotCredentials(),
                SamlCode::InvalidSetting,
                '[SAML_4880] The setting "decryptionCredentials" must be a list of Credential.',
                ['setting' => 'decryptionCredentials'],
                false,
            ],
            'InvalidSettingException::noDecryptionCredential' => [
                static fn(): SamlException => InvalidSettingException::noDecryptionCredential(),
                SamlCode::InvalidSetting,
                '[SAML_4880] The setting "decryptionCredentials" must hold at least one credential when assertions must be encrypted.',
                ['setting' => 'decryptionCredentials'],
                false,
            ],
            'InvalidSettingException::idpLogoutUrlRequired' => [
                static fn(): SamlException => InvalidSettingException::idpLogoutUrlRequired(),
                SamlCode::InvalidSetting,
                '[SAML_4880] The setting "singleLogoutServiceUrl" of the identity provider is required for logout.',
                ['setting' => 'singleLogoutServiceUrl'],
                false,
            ],
            'InvalidSettingException::spLogoutUrlRequired' => [
                static fn(): SamlException => InvalidSettingException::spLogoutUrlRequired(),
                SamlCode::InvalidSetting,
                '[SAML_4880] The setting "singleLogoutServiceUrl" of the service provider is required for logout.',
                ['setting' => 'singleLogoutServiceUrl'],
                false,
            ],
            'InvalidSettingException::clockSkewOutOfRange' => [
                static fn(): SamlException => InvalidSettingException::clockSkewOutOfRange(),
                SamlCode::InvalidSetting,
                '[SAML_4880] The setting "clockSkew" must be between 0 and 300 seconds.',
                ['setting' => 'clockSkew'],
                false,
            ],
            'InvalidSettingException::maxMessageBytesOutOfRange' => [
                static fn(): SamlException => InvalidSettingException::maxMessageBytesOutOfRange(),
                SamlCode::InvalidSetting,
                '[SAML_4880] The setting "maxMessageBytes" must be between 4096 and 10485760.',
                ['setting' => 'maxMessageBytes'],
                false,
            ],
            'InvalidSettingException::notAListOf' => [
                static fn(): SamlException => InvalidSettingException::notAListOf(setting: 'setting-notAListOf', enum: 'enum-notAListOf'),
                SamlCode::InvalidSetting,
                '[SAML_4880] The setting "setting-notAListOf" must be a non-empty list of enum-notAListOf cases.',
                ['setting' => 'setting-notAListOf'],
                false,
            ],
            'InvalidCertificateException::noPemBlock' => [
                static fn(): SamlException => InvalidCertificateException::noPemBlock(),
                SamlCode::InvalidCertificate,
                '[SAML_4881] The certificate cannot be used: no PEM certificate block was found.',
                [],
                false,
            ],
            'InvalidCertificateException::notBase64' => [
                static fn(): SamlException => InvalidCertificateException::notBase64(),
                SamlCode::InvalidCertificate,
                '[SAML_4881] The certificate cannot be used: it is not base64.',
                [],
                false,
            ],
            'InvalidCertificateException::notX509' => [
                static fn(): SamlException => InvalidCertificateException::notX509(),
                SamlCode::InvalidCertificate,
                '[SAML_4881] The certificate cannot be used: it is not an X.509 certificate.',
                [],
                false,
            ],
            'InvalidCertificateException::weakKey' => [
                static fn(): SamlException => InvalidCertificateException::weakKey(),
                SamlCode::InvalidCertificate,
                '[SAML_4881] The certificate cannot be used: the key must be RSA of at least 2048 bits or ECDSA on P-256, P-384 or P-521.',
                [],
                false,
            ],
            'InvalidPrivateKeyException::notPem' => [
                static fn(): SamlException => InvalidPrivateKeyException::notPem(),
                SamlCode::InvalidPrivateKey,
                '[SAML_4882] The private key cannot be used: it is not a PEM private key, or the passphrase is wrong.',
                [],
                false,
            ],
            'InvalidPrivateKeyException::weakKey' => [
                static fn(): SamlException => InvalidPrivateKeyException::weakKey(),
                SamlCode::InvalidPrivateKey,
                '[SAML_4882] The private key cannot be used: it must be RSA of at least 2048 bits or ECDSA on P-256, P-384 or P-521.',
                [],
                false,
            ],
            'InvalidPrivateKeyException::notOfCertificate' => [
                static fn(): SamlException => InvalidPrivateKeyException::notOfCertificate(),
                SamlCode::InvalidPrivateKey,
                '[SAML_4882] The private key cannot be used: the certificate does not publish this key.',
                [],
                false,
            ],
            'InvalidPrivateKeyException::cannotSign' => [
                static fn(): SamlException => InvalidPrivateKeyException::cannotSign(),
                SamlCode::InvalidPrivateKey,
                '[SAML_4882] The private key cannot be used: OpenSSL could not sign with it.',
                [],
                false,
            ],
            'InvalidMetadataException::noIdentityProvider' => [
                static fn(): SamlException => InvalidMetadataException::noIdentityProvider(),
                SamlCode::InvalidMetadata,
                '[SAML_4883] The metadata cannot be used: it describes no SAML 2.0 identity provider.',
                [],
                false,
            ],
            'InvalidMetadataException::noSuchEntity' => [
                static fn(): SamlException => InvalidMetadataException::noSuchEntity(entityId: 'entityId-noSuchEntity'),
                SamlCode::InvalidMetadata,
                '[SAML_4883] The metadata cannot be used: it describes no SAML 2.0 identity provider with that entity ID.',
                ['entityId' => 'entityId-noSuchEntity'],
                false,
            ],
            'InvalidMetadataException::severalEntities' => [
                static fn(): SamlException => InvalidMetadataException::severalEntities(),
                SamlCode::InvalidMetadata,
                '[SAML_4883] The metadata cannot be used: it describes several entities; name the one to use.',
                [],
                false,
            ],
            'InvalidMetadataException::noSingleSignOn' => [
                static fn(): SamlException => InvalidMetadataException::noSingleSignOn(),
                SamlCode::InvalidMetadata,
                '[SAML_4883] The metadata cannot be used: it has no single sign-on service over HTTP-Redirect or HTTP-POST.',
                [],
                false,
            ],
            'InvalidMetadataException::noSigningCertificate' => [
                static fn(): SamlException => InvalidMetadataException::noSigningCertificate(),
                SamlCode::InvalidMetadata,
                '[SAML_4883] The metadata cannot be used: it publishes no signing certificate.',
                [],
                false,
            ],
            'InvalidMetadataException::unreadable' => [
                static fn(): SamlException => InvalidMetadataException::unreadable(previous: EmptyMessageException::noContent()),
                SamlCode::InvalidMetadata,
                '[SAML_4883] The metadata cannot be used: it is not a SAML message the reader accepts.',
                [],
                true,
            ],
        ];
    }

    /** @param array<string, mixed> $data */
    #[DataProvider('namedConstructors')]
    #[Test]
    public function aNamedConstructorWritesItsRuleAndKeepsItsData(\Closure $build, SamlCode $code, string $message, array $data, bool $keepsARefusal): void
    {
        $failure = $build();

        self::assertInstanceOf(SamlException::class, $failure);
        self::assertSame($code, $failure->errorCode);
        self::assertSame($code->value, $failure->getCode());
        self::assertSame($message, $failure->getMessage());

        foreach ($data as $property => $value) {
            self::assertSame($value, $failure->{$property}, $property);
        }

        self::assertSame($keepsARefusal, $failure->getPrevious() instanceof EmptyMessageException);
    }

    #[Test]
    public function everyNamedConstructorHasACase(): void
    {
        $named = [];

        foreach (glob(__DIR__ . '/../../../src/Exception/*Exception.php') ?: [] as $file) {
            $name = 'KaririCode\\Saml\\Exception\\' . basename($file, '.php');

            if (!class_exists($name) && !interface_exists($name)) {
                self::fail($name . ' is not a type');
            }

            $class = new ReflectionClass($name);

            foreach ($class->getMethods(ReflectionMethod::IS_PUBLIC | ReflectionMethod::IS_STATIC) as $method) {
                if ($method->getDeclaringClass()->getName() === $class->getName()) {
                    $named[] = $class->getShortName() . '::' . $method->getName();
                }
            }
        }

        sort($named);
        $cases = array_keys(self::namedConstructors());
        sort($cases);

        self::assertSame($named, $cases);
    }
}
