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
 *     $container->register(new SamlServiceProvider($spSettings, $idpSettings, $replayCache));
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
