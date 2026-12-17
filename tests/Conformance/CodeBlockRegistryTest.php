<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Conformance;

use KaririCode\Exception\ErrorCodeTable;
use KaririCode\Saml\Exception\SamlCode;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * SamlCode against the ecosystem registry of record, CODE-BLOCKS.md of
 * kariricode/exception, read from the installed package (ADR-005).
 */
#[CoversNothing]
final class CodeBlockRegistryTest extends TestCase
{
    private const string REGISTRY = __DIR__ . '/../../vendor/kariricode/exception/CODE-BLOCKS.md';

    #[Test]
    public function samlCodeIsAValidCodeTable(): void
    {
        $table = new ErrorCodeTable(SamlCode::class);

        self::assertSame('SAML', $table->prefix);
        self::assertSame([4800, 4899], [$table->block->first, $table->block->last]);
    }

    #[Test]
    public function theRegistryGivesThisPackageItsBlockAndPrefix(): void
    {
        $rows = array_values(array_filter(
            file(self::REGISTRY, FILE_IGNORE_NEW_LINES) ?: [],
            static fn(string $line): bool => str_contains($line, '| kariricode/saml |'),
        ));

        self::assertCount(1, $rows, 'one block for kariricode/saml');
        self::assertMatchesRegularExpression('/\A\| 4800–4899 \| SAML \| kariricode\/saml \| (released|claimed) \|/u', $rows[0]);
    }

    #[Test]
    public function codesFollowTheDocumentedLayout(): void
    {
        $ranges = [
            'a message the service provider cannot read' => [4800, 4819],
            'a signature or an encryption that does not hold' => [4820, 4849],
            'a rule of the Web Browser SSO profile or of logout' => [4850, 4879],
            'a setting of the package' => [4880, 4899],
        ];

        foreach (SamlCode::cases() as $case) {
            $inRange = array_filter($ranges, static fn(array $range): bool => $case->value >= $range[0] && $case->value <= $range[1]);
            self::assertCount(1, $inRange, $case->name . ' sits in a documented range');
        }

        self::assertCount(39, SamlCode::cases());
    }
}
