# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Tested up to WordPress 7.2.

## [1.0.0] - 2026-12-04

First release.

### Added

- Daily checks of WordPress core, every installed plugin and every theme against the Wordfence Intelligence vulnerability data feed (API v3), downloaded whole and matched locally, read one record at a time from a temporary file.
- Exploited-in-the-wild flaws first, from CISA's Known Exploited Vulnerabilities catalogue, then by severity and CVSS score.
- The smallest fixed version for each finding, and WordPress's own one-click update link when it knows the update.
- A dashboard widget (also on the network dashboard), Tools › Security alerts (Network Admin › Dashboard on multisite) and a Site Health test.
- "Check now", in the background through WP-Cron; rematching without a download after plugins, themes or WordPress change.
- Optional emails, off by default: one per check with new findings, never the same finding twice.
- Clear notices when the key is missing or refused, when Wordfence rate-limits, or when a feed can't be reached or read; the last results are kept.
- The API key from the settings, the `RUVELO_SECURITY_ALERTS_WORDFENCE_KEY` constant or a filter.
- WP-CLI (`wp ruvelo-security-alerts check|list`), actions and filters.
- Multisite: network-wide settings and results, one check per network from the main site.
- An uninstall that removes every option and the schedule.

[Unreleased]: https://github.com/Ruvelo/wp-security-alerts/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/Ruvelo/wp-security-alerts/releases/tag/v1.0.0
