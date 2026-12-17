<?php

declare(strict_types=1);

/*
 * Fixtures the documentation examples share (KaririCode Spec 4.6.0 §17.3).
 *
 * `kcode docs:examples:run` runs every PHP example of the README and of
 * docs/ in a fresh process, after Composer's autoloader and this file. The
 * examples need an identity provider: DemoIdentityProvider, loaded from
 * Fixture/ the first time an example uses it, makes the keys at run time
 * and signs the responses an identity provider would post.
 */

spl_autoload_register(static function (string $class): void {
    $file = __DIR__ . '/Fixture/' . $class . '.php';

    if (preg_match('/\A[A-Za-z]+\z/', $class) === 1 && is_file($file)) {
        require $file;
    }
});
