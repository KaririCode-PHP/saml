<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core;

use KaririCode\Saml\Exception\SamlConfigurationException;

// ── Core: Url ────────────────────────────────────────────────────────
// Checks that a configured endpoint is an absolute HTTP(S) URL.
// ─────────────────────────────────────────────────────────────────────

/**
 * Endpoints are compared as configured with the Destination, Recipient
 * and AssertionConsumerServiceURL of the messages, so they must be the
 * exact absolute URLs the parties publish.
 *
 * Preconditions: none.
 *
 * Thread-safety: stateless.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     Url::absolute('https://sp.example/saml/acs', 'assertionConsumerServiceUrl');
 *
 * References: SAML bindings §3.4.5.2, §3.5.5.2; RFC 3986 §4.3.
 *
 * @internal
 */
final readonly class Url
{
    public static function absolute(string $url, string $setting): string
    {
        $scheme = parse_url($url, PHP_URL_SCHEME);
        $host = parse_url($url, PHP_URL_HOST);

        if (!in_array(needle: $scheme, haystack: ['https', 'http'], strict: true) || !is_string($host) || $host === '' || preg_match('/[\s"<>]/', $url) === 1) {
            throw SamlConfigurationException::invalidSetting($setting, 'must be an absolute http or https URL');
        }

        return $url;
    }
}
