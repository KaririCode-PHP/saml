<?php

declare(strict_types=1);

namespace KaririCode\Saml\Configuration;

use KaririCode\Saml\Enum\BlockCipher;
use KaririCode\Saml\Enum\DigestAlgorithm;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\Exception\InvalidSettingException;

// ── Configuration: SecurityPolicy ────────────────────────────────────
// What the service provider accepts from the identity provider.
// ─────────────────────────────────────────────────────────────────────

/**
 * Sets how strictly the messages of the identity provider are checked: the
 * allowlists of algorithms (ASVS 5.0 V9.1.2), the clock skew allowed
 * around every validity window, the size limit of a message, and three
 * choices of the profile: whether the assertion itself must be signed
 * (the default, as SAML profiles §4.1.4.5 asks for the POST binding),
 * whether it must be encrypted, and whether a response that answers no
 * request of this service provider is accepted (it is not by default).
 * AES-CBC is accepted only when listed here, and then only for a signed
 * assertion (ADR-003).
 *
 * Preconditions: non-empty allowlists; a skew of 0 to 300 seconds; a
 * limit of 4 KiB to 10 MiB.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\Configuration\SecurityPolicy;
 * use KaririCode\Saml\Enum\BlockCipher;
 *
 * $policy = new SecurityPolicy(clockSkew: 60);
 *
 * assert($policy->wantAssertionsSigned && !$policy->allowUnsolicited);
 * assert(!in_array(BlockCipher::Aes256Cbc, $policy->blockCiphers, true));
 * ```
 *
 * References: ADR-002; ADR-003; ADR-004; ASVS 5.0 V9.1.2, V9.2.1, V11.3.2,
 * V11.3.3.
 *
 * @api
 */
final readonly class SecurityPolicy
{
    /**
     * @param list<SignatureAlgorithm> $signatureAlgorithms
     * @param list<DigestAlgorithm> $digestAlgorithms
     * @param list<BlockCipher> $blockCiphers
     */
    public function __construct(
        public array $signatureAlgorithms = [SignatureAlgorithm::RsaSha256, SignatureAlgorithm::RsaSha512, SignatureAlgorithm::EcdsaSha256, SignatureAlgorithm::EcdsaSha512],
        public array $digestAlgorithms = [DigestAlgorithm::Sha256, DigestAlgorithm::Sha512],
        public array $blockCiphers = [BlockCipher::Aes128Gcm, BlockCipher::Aes192Gcm, BlockCipher::Aes256Gcm],
        public int $clockSkew = 120,
        public int $maxMessageBytes = 262144,
        public bool $wantAssertionsSigned = true,
        public bool $wantAssertionsEncrypted = false,
        public bool $allowUnsolicited = false,
    ) {
        self::listOf(values: $signatureAlgorithms, type: SignatureAlgorithm::class, setting: 'signatureAlgorithms');
        self::listOf(values: $digestAlgorithms, type: DigestAlgorithm::class, setting: 'digestAlgorithms');
        self::listOf(values: $blockCiphers, type: BlockCipher::class, setting: 'blockCiphers');

        if ($clockSkew < 0 || $clockSkew > 300) {
            throw InvalidSettingException::clockSkewOutOfRange();
        }

        if ($maxMessageBytes < 4096 || $maxMessageBytes > 10485760) {
            throw InvalidSettingException::maxMessageBytesOutOfRange();
        }
    }

    /**
     * @param array<mixed> $values
     * @param class-string $type
     */
    private static function listOf(array $values, string $type, string $setting): void
    {
        if ($values === [] || !array_is_list($values) || array_filter($values, static fn(mixed $value): bool => !$value instanceof $type) !== []) {
            throw InvalidSettingException::notAListOf($setting, substr((string) strrchr($type, '\\'), 1));
        }
    }
}
