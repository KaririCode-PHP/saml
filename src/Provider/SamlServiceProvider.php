<?php

declare(strict_types=1);

namespace KaririCode\Saml\Provider;

use KaririCode\Contract\DI\BindableContainer;
use KaririCode\Contract\DI\ServiceProvider as ContainerProvider;
use KaririCode\Saml\Configuration\IdentityProviderSettings;
use KaririCode\Saml\Configuration\ServiceProviderSettings;
use KaririCode\Saml\Contract\ReplayCache;
use KaririCode\Saml\Core\Metadata\MetadataReader;
use KaririCode\Saml\Core\ServiceProvider;
use Override;
use Psr\Clock\ClockInterface;

// ── Provider: SamlServiceProvider ────────────────────────────────────
// Registers the SAML service provider in a KaririCode container.
// ─────────────────────────────────────────────────────────────────────

/**
 * One setup of the package: the ServiceProvider built from the settings,
 * the replay cache and the clock given here, and a MetadataReader for the
 * identity provider's metadata.
 *
 * Preconditions: valid settings; a shared replay cache in production.
 *
 * Thread-safety: immutable.
 *
 * Side effects: register() binds instances in the container.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Contract\DI\BindableContainer;
 * use KaririCode\Saml\Configuration\IdentityProviderSettings;
 * use KaririCode\Saml\Configuration\ServiceProviderSettings;
 * use KaririCode\Saml\Core\InMemoryReplayCache;
 * use KaririCode\Saml\Core\Metadata\MetadataReader;
 * use KaririCode\Saml\Core\ServiceProvider;
 * use KaririCode\Saml\Core\SystemClock;
 * use KaririCode\Saml\Provider\SamlServiceProvider;
 * use KaririCode\Saml\ValueObject\Certificate;
 *
 * $key = openssl_pkey_new(['private_key_bits' => 2048]);
 * $csr = openssl_csr_new(['commonName' => 'idp.example'], $key);
 * openssl_x509_export(openssl_csr_sign($csr, null, $key, 365), $pem);
 * $container = new class implements BindableContainer {
 *     private array $entries = [];
 *     public function get(string $id): mixed { return $this->entries[$id]; }
 *     public function has(string $id): bool { return isset($this->entries[$id]); }
 *     public function bind(string $abstract, callable|string|null $concrete,
 *         bool $singleton = false): void {}
 *     public function instance(string $abstract, mixed $value): void
 *     {
 *         $this->entries[$abstract] = $value;
 *     }
 * };
 * (new SamlServiceProvider(
 *     new ServiceProviderSettings('https://sp.example/saml', 'https://sp.example/acs'),
 *     new IdentityProviderSettings('https://idp.example', 'https://idp.example/sso', [
 *         Certificate::fromPem($pem),
 *     ]),
 *     new InMemoryReplayCache(new SystemClock()),
 * ))->register($container);
 *
 * assert($container->has(ServiceProvider::class) && $container->has(MetadataReader::class));
 * ```
 *
 * References: ADR-001; kariricode/contract, DI\ServiceProvider.
 *
 * @api
 */
final readonly class SamlServiceProvider implements ContainerProvider
{
    public function __construct(
        private ServiceProviderSettings $sp,
        private IdentityProviderSettings $idp,
        private ReplayCache $replays,
        private ?ClockInterface $clock = null,
    ) {}

    #[Override]
    public function register(BindableContainer $container): void
    {
        $container->instance(ServiceProvider::class, new ServiceProvider(sp: $this->sp, idp: $this->idp, replays: $this->replays, clock: $this->clock));
        $container->instance(MetadataReader::class, new MetadataReader());
    }

    #[Override]
    public function boot(): void {}
}
