# Contributing to Ruvelo Security Alerts

Thanks for helping! Bug reports, docs fixes and features are all welcome.

## Before you start

- **Bugs:** [open an issue](https://github.com/Ruvelo/wp-security-alerts/issues/new/choose) with the steps to reproduce, or go straight to a pull request with a failing test.
- **Features:** open an issue first if it's more than a small change, so we can agree on the shape before you spend time on it.
- **Security issues:** don't open an issue. See [SECURITY.md](https://github.com/Ruvelo/.github/blob/main/SECURITY.md).

## Setup

You need PHP 8.2+, Composer and WP-CLI. No database server: locally, WordPress runs on SQLite.

```bash
git clone https://github.com/<you>/wp-security-alerts && cd wp-security-alerts
composer install
bin/dev-site.sh            # WordPress on SQLite in .wp/, with the plugin active
wp server --path=.wp --port=8991
composer check
```

Sign in at `http://localhost:8991/wp-admin` as `admin` / `password`. Real checks need a Wordfence Intelligence API key; the tests never make a request.

`composer check` runs exactly what CI runs:

| Command | What it does |
|---|---|
| `composer test` | PHPUnit integration tests (wp-phpunit; SQLite locally, MySQL in CI). `WP_MULTISITE=1 composer test` runs them on multisite |
| `composer lint` | Code style (Pint) and the WordPress security, i18n and PHP 8.2+ compatibility sniffs (PHPCS) |
| `composer format` | Fix code style |
| `composer analyse` | Static analysis (PHPStan level 8 with the WordPress extension) |
| `composer zip` | Build `build/ruvelo-security-alerts.zip` |
| `composer pot` | Regenerate `languages/ruvelo-security-alerts.pot` |

## Making a change

1. Branch from `main`.
2. Write a test that fails without your change, in `tests/Feature`. Requests are faked through `pre_http_request` in `tests/TestCase.php`.
3. Keep the public surface stable: hook names and arguments, the finding's keys, option names, the WP-CLI commands and the constant. If you must change one, say so in the PR.
4. Run `composer format` and `composer check`.
5. Add a line under **Unreleased** in [CHANGELOG.md](CHANGELOG.md).

## Where things live

```
ruvelo-security-alerts.php  Plugin header and a tiny PSR-4 loader
src/Checker.php             Full checks (download, match, store, notify) and rematches
src/Feed/                   Wordfence Intelligence, CISA KEV, and the streaming JSON reader
src/Inventory.php           What is installed: core, plugins, themes
src/Scanner.php             Matching and ordering, no I/O
src/Versions.php            Version ranges and the fixed version
src/Notifications.php       The optional email
src/Admin/                  The screen, the dashboard widget, Site Health
src/Cli/                    WP-CLI
```

## Style

- `declare(strict_types=1)` everywhere, typed properties and return types; nothing newer than PHP 8.2.
- No `@phpstan-ignore` or baseline entries: fix the cause. `phpcs:ignore` only with a reason.
- Comments explain *why*, not *what*.
- No request from an admin page load; downloads only from WP-Cron or WP-CLI.
- UI follows the [Ruvelo house style](https://github.com/Ruvelo/.github/blob/main/BRAND.md).

By contributing you agree that your work is released under the [GPL-2.0-or-later license](LICENSE) and that you'll follow the [code of conduct](https://github.com/Ruvelo/.github/blob/main/CODE_OF_CONDUCT.md).
