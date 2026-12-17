<?php

declare(strict_types=1);

use KaririCode\Saml\Tests\Fixture\Keys;
use KaririCode\Saml\Tests\Support\Dom;
use KaririCode\Saml\Tests\Support\Idp;
use KaririCode\Saml\ValueObject\PendingRequest;

/**
 * The identity provider of the documentation examples: its certificate,
 * the service provider's key pair, and the samlp:Response it would post to
 * https://sp.example/saml/acs, signed now with its key.
 */
final class DemoIdentityProvider
{
    public static function certificatePem(): string
    {
        return Keys::rsa('idp')[1];
    }

    public static function serviceProviderKeyPem(): string
    {
        return Keys::rsa('sp')[0];
    }

    public static function serviceProviderCertificatePem(): string
    {
        return Keys::rsa('sp')[1];
    }

    /** The SAMLResponse form field the identity provider posts in answer to the request. */
    public static function postResponse(PendingRequest $pending): string
    {
        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));

        return Idp::response(
            $now,
            assertion: Dom::all(
                Dom::attribute('Assertion', 'ID', '_' . bin2hex(random_bytes(20))),
                Dom::attribute('SubjectConfirmationData', 'InResponseTo', $pending->id),
            ),
            response: Dom::attribute('Response', 'InResponseTo', $pending->id),
        );
    }

    /** The raw query string of a signed LogoutRequest the identity provider sends. */
    public static function logoutRequestQuery(): string
    {
        $now = new DateTimeImmutable('now', new DateTimeZone('UTC'));

        return Idp::redirect(Idp::logoutRequest($now), 'SAMLRequest', 'rs-1');
    }

}
