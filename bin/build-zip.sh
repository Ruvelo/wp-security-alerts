#!/usr/bin/env bash
# Builds build/ruvelo-security-alerts.zip: the plugin as WordPress.org and the
# GitHub release ship it. No Composer needed at runtime (the plugin has its
# own PSR-4 loader), so vendor/ isn't included.
set -euo pipefail
cd "$(dirname "$0")/.."

out=build/ruvelo-security-alerts
rm -rf build && mkdir -p "$out"
cp ruvelo-security-alerts.php uninstall.php readme.txt LICENSE "$out/"
cp -R src assets languages "$out/"
if command -v zip >/dev/null; then
    (cd build && zip -qr ruvelo-security-alerts.zip ruvelo-security-alerts)
else
    (cd build && python3 -m zipfile -c ruvelo-security-alerts.zip ruvelo-security-alerts)
fi
echo "build/ruvelo-security-alerts.zip ($(du -h build/ruvelo-security-alerts.zip | cut -f1))"
