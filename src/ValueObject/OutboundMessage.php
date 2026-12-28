<?php

declare(strict_types=1);

namespace KaririCode\Saml\ValueObject;

use KaririCode\Saml\Enum\Binding;

// ── ValueObject: OutboundMessage ─────────────────────────────────────
// A message for the identity provider, ready for the browser.
// ─────────────────────────────────────────────────────────────────────

/**
 * Takes the browser to the identity provider with a request or an answer.
 * With HTTP-Redirect, send the browser to $url (303 See Other); with
 * HTTP-POST, answer with html(), a page whose form posts $fields to $url
 * by itself, and shows a button when the script cannot run. When the
 * message is a request, keep $pending in the session to check the answer.
 *
 * Preconditions: none; the service provider builds it.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\Enum\Binding;
 * use KaririCode\Saml\ValueObject\OutboundMessage;
 *
 * $message = new OutboundMessage(
 *     Binding::HttpPost,
 *     'https://idp.example/sso',
 *     ['SAMLRequest' => 'PHNhbWxwOkF1dGhuUmVxdWVzdC8+'],
 * );
 *
 * $page = $message->html(cspNonce: 'r4nd0m');
 *
 * assert(str_contains($page, 'action="https://idp.example/sso"'));
 * assert(str_contains($page, '<script nonce="r4nd0m">'));
 * ```
 *
 * References: ADR-005; SAML bindings §3.4.4, §3.5.4.
 *
 * @api
 */
final readonly class OutboundMessage
{
    /**
     * @param array<string, string> $fields the form fields of an HTTP-POST message
     */
    public function __construct(
        public Binding $binding,
        public string $url,
        public array $fields = [],
        public ?PendingRequest $pending = null,
    ) {}

    /**
     * The page that delivers the message: for HTTP-POST, a form posted by a
     * script as soon as the page loads, with a visible button in case the
     * script cannot run; for HTTP-Redirect, a link to the URL. Pass the
     * nonce of your Content-Security-Policy so the script may run under it.
     */
    public function html(?string $cspNonce = null): string
    {
        $head = '<!DOCTYPE html><html><head><meta charset="utf-8"><title>SAML</title></head><body>';

        if ($this->binding === Binding::HttpRedirect) {
            return $head . '<p><a href="' . self::escape($this->url) . '">Continue</a></p></body></html>';
        }

        $inputs = '';

        foreach ($this->fields as $name => $value) {
            $inputs .= '<input type="hidden" name="' . self::escape($name) . '" value="' . self::escape($value) . '">';
        }

        $nonce = $cspNonce === null ? '' : ' nonce="' . self::escape($cspNonce) . '"';

        return $head . '<form method="post" action="' . self::escape($this->url) . '">' . $inputs
            . '<button type="submit">Continue</button></form>'
            . '<script' . $nonce . '>document.forms[0].submit();</script></body></html>';
    }

    private static function escape(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8');
    }
}
