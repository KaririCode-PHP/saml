<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\CodeBlock;
use KaririCode\Exception\ErrorCode;
use Override;

// ── Exception: SamlCode ──────────────────────────────────────────────
// The codes of block SAML 4800–4899 in kariricode/exception's registry.
// ─────────────────────────────────────────────────────────────────────

/**
 * Every code the package throws. 4800–4819 are a message the service
 * provider cannot read, 4820–4849 signatures and encryption, 4850–4879 the
 * rules of the Web Browser SSO profile and of logout, 4880–4899 a setting
 * of the package. A code is stable: a case is never renumbered or reused
 * (registry rule 4).
 *
 * Preconditions: none.
 *
 * Thread-safety: an enum.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\Exception\SamlCode;
 *
 * $code = SamlCode::from(4821);
 *
 * assert($code === SamlCode::SignatureInvalid);
 * assert(SamlCode::prefix() === 'SAML');
 * ```
 *
 * References: ADR-006; kariricode/exception, CODE-BLOCKS.md.
 *
 * @api
 */
enum SamlCode: int implements ErrorCode
{
    case EmptyMessage = 4800;
    case MessageTooLarge = 4801;
    case MalformedXml = 4802;
    case DocumentTypeDeclaration = 4803;
    case UnexpectedEncoding = 4804;
    case UnexpectedElement = 4805;
    case MissingAttribute = 4806;
    case InvalidEncoding = 4807;
    case BindingParameter = 4808;
    case RelayStateTooLong = 4809;
    case UnsupportedVersion = 4810;
    case InvalidTimestamp = 4811;
    case SignatureMissing = 4820;
    case SignatureInvalid = 4821;
    case DigestMismatch = 4822;
    case AlgorithmNotAllowed = 4823;
    case ReferenceMismatch = 4824;
    case DuplicateId = 4825;
    case MalformedSignature = 4826;
    case DecryptionFailed = 4827;
    case EncryptionRequired = 4828;
    case StatusNotSuccess = 4850;
    case IssuerMismatch = 4851;
    case DestinationMismatch = 4852;
    case InResponseToMismatch = 4853;
    case UnsolicitedResponse = 4854;
    case AssertionCount = 4855;
    case NotYetValid = 4856;
    case Expired = 4857;
    case AudienceMismatch = 4858;
    case NoBearerConfirmation = 4859;
    case Replayed = 4860;
    case NoAuthnStatement = 4861;
    case UnknownCondition = 4862;
    case MissingSubject = 4863;
    case InvalidSetting = 4880;
    case InvalidCertificate = 4881;
    case InvalidPrivateKey = 4882;
    case InvalidMetadata = 4883;

    #[Override]
    public static function prefix(): string
    {
        return 'SAML';
    }

    #[Override]
    public static function block(): CodeBlock
    {
        return new CodeBlock(4800, 4899);
    }
}
