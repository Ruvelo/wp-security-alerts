=== Ruvelo Security Alerts ===
Contributors: francoisbultez
Tags: security, vulnerabilities, vulnerability scanner, site health, updates
Requires at least: 7.0
Tested up to: 7.1
Requires PHP: 8.2
Stable tag: 1.0.0
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Know when WordPress, a plugin or a theme on your site has a known vulnerability, with flaws attackers are exploiting first.

== Description ==

Ruvelo Security Alerts checks WordPress, every installed plugin and every theme against a database of known vulnerabilities, every day, and tells you what to update.

**Install and activate. That's it.** The plugin asks for one thing, a free Wordfence Intelligence API key (a one-minute signup), and starts checking as soon as you paste it.

= What you get =

* **A dashboard widget** with the worst findings and how many there are.
* **Tools › Security alerts**, listing every vulnerable plugin, theme or WordPress version, with the installed version, the version that fixes it, and an **Update now** button when WordPress knows the update.
* **Exploited flaws first.** Vulnerabilities that CISA lists as exploited in the wild go to the top, whatever their score, with the date they were listed. Then critical, high, medium and low.
* **A Site Health test**, so Tools › Site Health tells you too.
* **A daily check** in the background through WP-Cron, and a **Check now** button. Admin pages only read the stored results: they never wait for a download.
* **Updated straight away** after you update, install or remove a plugin or theme, without downloading anything again.
* **Private by design.** The whole vulnerability feed is downloaded and matched on your server, so your list of plugins, themes and versions never leaves it.

= Optional settings =

* **Email alerts**, off by default: one email when a check finds something new, exploited flaws first. Never the same finding twice. Send it to the administration address or any addresses you choose.
* **The API key in wp-config.php**: `define( 'RUVELO_SECURITY_ALERTS_WORDFENCE_KEY', '…' );` keeps it out of the database.

= Our promises =

* **No nags, no upsells, no "pro" version.** No admin notices outside the plugin's own screens and the dashboard widget.
* **No tracking.** The only requests are the two feed downloads described below.
* **Uninstall cleans up.** Deleting the plugin removes its settings, its results and its schedule.
* **Accessible**: labelled controls, real table headers, and badges that say in words what their colour means.

Ruvelo Security Alerts is built by [Valtry](https://valtry.co.uk/?utm_source=ruvelo&utm_medium=wordpress&utm_campaign=wp-security-alerts), the website security scanner, as part of Ruvelo, its free and open-source extensions for WordPress, Laravel and other PHP frameworks. The code and issues are on [GitHub](https://github.com/Ruvelo/wp-security-alerts).

== External services ==

This plugin connects to two services, only from WP-Cron (the daily check, or after you click **Check now**) or WP-CLI, never while an admin page loads.

**Wordfence Intelligence vulnerability data feed**, by Defiant, Inc. It is the list of known vulnerabilities in WordPress core, plugins and themes. Once a day the plugin downloads the whole feed from `https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production` and keeps only the entries about software installed on your site. What is sent: your API key, in an `Authorization` header. Nothing else: not your site's address, plugins, themes or versions. Nothing is sent until you add a key. [Terms and conditions](https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/), [privacy policy](https://www.wordfence.com/privacy-policy/).

**CISA Known Exploited Vulnerabilities catalogue**, by the US Cybersecurity and Infrastructure Security Agency. It lists vulnerabilities attackers are using. After a successful Wordfence download, the plugin downloads the whole public catalogue from `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`. Nothing is sent. [Website policies](https://www.cisa.gov/website-policies), [privacy policy](https://www.cisa.gov/privacy-policy).

Both requests identify themselves as `ruvelo-security-alerts` instead of WordPress's default, which includes your site's address.

== Installation ==

1. Install and activate the plugin from Plugins › Add New, or with `wp plugin install ruvelo-security-alerts --activate`. On multisite, network-activate it.
2. Open Tools › Security alerts (on multisite: Network Admin › Dashboard › Security alerts) and follow the three steps to get your free Wordfence Intelligence API key.
3. Paste it and save. The first check starts in the background; reload the page a minute later.

== Frequently Asked Questions ==

= Why do I need a Wordfence key? =

Wordfence Intelligence is free, including for commercial use, but its current vulnerability feed (API v3) asks for an API key. Sign in or create a free account on wordfence.com, open Integrations, and create a Wordfence Intelligence API key. You don't need the Wordfence plugin, and this plugin works alongside it.

= Does it send my plugin list anywhere? =

No. The plugin downloads the whole feed and matches it on your server. Only the API key is sent, to Wordfence.

= Will it slow down my site? =

No. Checks run in the background through WP-Cron. The feed is large, so it is read one entry at a time from a temporary file and never held in memory; the file is deleted straight after. Admin pages, the widget and Site Health only read the stored results.

= My site gets little traffic. Does the daily check still run? =

WP-Cron runs when someone visits the site. On a quiet site, set up a real cron job for WP-Cron, or run `wp ruvelo-security-alerts check` from your server's crontab.

= What does "exploited in the wild" mean? =

The vulnerability's CVE is in CISA's Known Exploited Vulnerabilities catalogue: there is evidence attackers are using it. Update those first, today.

= A finding has no fix. What should I do? =

If no fixed version exists yet, consider deactivating and deleting the plugin or theme until there is one, or replacing it. The finding's link explains the flaw.

= Can a plugin that isn't on WordPress.org be matched wrongly? =

Vulnerabilities are matched by slug, the plugin's folder name, as WordPress.org and Wordfence use it. A custom plugin that happens to share a WordPress.org plugin's folder name could be matched by mistake. Rename its folder, or leave it out with the `ruvelo_security_alerts_inventory` filter.

= What happens when Wordfence or CISA can't be reached? =

The screen says so in plain words and keeps showing the results of the last check that worked. Nothing is lost and no email is sent about it; the next check tries again.

= Does it work on multisite? =

Yes. Network-activate it. One check covers the whole network, from the main site. The screen is under Network Admin › Dashboard, and only super admins see findings.

= Is there a WP-CLI command? =

`wp ruvelo-security-alerts check` downloads the feeds and checks now; `wp ruvelo-security-alerts list` prints the last results. Both take `--format=json`.

= Can developers hook in? =

Actions: `ruvelo_security_alerts_checked` (every check, with the report) and `ruvelo_security_alerts_new_findings` (findings seen for the first time, with or without email). Filters: `ruvelo_security_alerts_wordfence_key`, `ruvelo_security_alerts_inventory`, `ruvelo_security_alerts_email_recipients`, `ruvelo_security_alerts_email`, `ruvelo_security_alerts_wordfence_url` and `ruvelo_security_alerts_kev_url`.

== Screenshots ==

1. Tools › Security alerts: an exploited flaw at the top, then by severity, each with the version that fixes it and an Update now button.
2. The dashboard widget.
3. The Site Health test.
4. Settings: the API key and the optional email.

== Changelog ==

= 1.0.0 =

* First release: daily checks of WordPress, plugins and themes against Wordfence Intelligence, exploited flaws first from CISA KEV, a dashboard widget, a Tools screen, a Site Health test and optional emails.

== Upgrade Notice ==

= 1.0.0 =

First release.
