#!/usr/bin/env bash
# Builds the local site in .wp/: WordPress on SQLite with the plugin
# symlinked in. The tests use the same WordPress. Then: wp server --path=.wp --port=8991
#   bin/dev-site.sh          create it if missing
#   bin/dev-site.sh --fresh  wipe the database first
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
SITE=$ROOT/.wp
PORT=${PORT:-8991}
WP_VERSION=${WP_VERSION:-7.1.3}

if [ ! -f "$SITE/wp-load.php" ]; then
    mkdir -p "$SITE"
    wp core download --path="$SITE" --version="$WP_VERSION" --quiet
fi
if [ ! -d "$SITE/wp-content/plugins/sqlite-database-integration" ]; then
    tmp=$(mktemp -d)
    curl -sSL -o "$tmp/sqlite.zip" https://downloads.wordpress.org/plugin/sqlite-database-integration.zip
    unzip -q "$tmp/sqlite.zip" -d "$SITE/wp-content/plugins/"
    rm -rf "$tmp"
fi
sed -e "s#{SQLITE_IMPLEMENTATION_FOLDER_PATH}#$SITE/wp-content/plugins/sqlite-database-integration#" \
    -e "s#{SQLITE_PLUGIN}#sqlite-database-integration/load.php#g" \
    "$SITE/wp-content/plugins/sqlite-database-integration/db.copy" > "$SITE/wp-content/db.php"
[ -f "$SITE/wp-config.php" ] || wp config create --path="$SITE" --dbname=wp --dbuser=x --dbpass=x --skip-check --quiet --extra-php <<'PHP'
define( 'WP_DEBUG', true );
define( 'WP_DEBUG_LOG', true );
define( 'WP_DEBUG_DISPLAY', false );
define( 'WP_ENVIRONMENT_TYPE', 'local' );
PHP
ln -sfn "$ROOT" "$SITE/wp-content/plugins/ruvelo-security-alerts"

if [ "${1:-}" = "--fresh" ]; then
    find "$SITE/wp-content/database" -name ".ht.sqlite*" -delete
fi
if ! wp core is-installed --path="$SITE" 2>/dev/null; then
    wp core install --path="$SITE" --url="http://localhost:$PORT" --title="Security alerts" --admin_user=admin --admin_password=password --admin_email=admin@example.test --skip-email --quiet
    wp plugin activate ruvelo-security-alerts --path="$SITE" --quiet
fi
echo "Ready: wp server --path=.wp --port=$PORT  (sign in as admin / password)"
echo "Add a key: wp eval --path=.wp 'Ruvelo\\WP\\SecurityAlerts\\Settings::update([\"wordfence_key\" => \"…\"]);'"
