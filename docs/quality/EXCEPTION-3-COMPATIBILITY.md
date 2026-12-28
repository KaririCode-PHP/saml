# Exception 3 compatibility candidate

The dependency range now accepts Exception 3.x alongside the existing
2.x range. No runtime source or benchmark changed. The committed lock keeps
Contract 2.16.1 and Exception 2.1.13; Composer 2.11.4 regenerated its metadata.
An actual alternative installation resolved published Contract 2.17.3 and
Exception 3.0.0, then the previous locked versions were restored.

Both dependency installations passed on PHP 8.4.29 with DevKit 1.14.2:
501 tests / 3,042 assertions, PHPStan maximum, Psalm level 1, and executable documentation
(9 passed). The alternative Composer dependency audit also passed.

No instruction benchmark is declared in devkit.php; no new baseline was introduced.

DevKit PHAR SHA-256:
e327eee05cedd853e5a043468ea4ba194b322067cb03e8df3648e28e92eba637.
Local results are not independent admission; exact-candidate CI, security
and remaining admission evidence are required.
