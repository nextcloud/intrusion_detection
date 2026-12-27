#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Checks that upgrading the app gives the same tables as installing it.
#
#   tests/compare-schemas.sh <server> <old app> <new app>
#
# <server>   a Nextcloud server checkout with its submodules; it is only read
# <old app>  the app's folder at the version to upgrade from
# <new app>  the app's folder at the version to check
#
# Two throwaway SQLite installations are set up in a temporary folder: one
# with the old app, upgraded to the new one, and one with the new app only.
# The script fails when the app's tables, columns or indexes differ.

set -euo pipefail

app=intrusion_detection

if [ $# -ne 3 ]; then
	sed -n '5,16s/^# \{0,1\}//p' "$0" >&2
	exit 2
fi
server=$(cd "$1" && pwd -P)
old=$(cd "$2" && pwd -P)
new=$(cd "$3" && pwd -P)

work=$(cd "$(mktemp -d)" && pwd -P)
trap 'rm -rf -- "$work"' EXIT

# occ <installation> <arguments…>
occ() {
	local dir=$1
	shift
	NEXTCLOUD_CONFIG_DIR="$work/$dir/config" php -d memory_limit=1G "$server/occ" --no-warnings "$@"
}

# use_app <installation> <app folder>: the server's own apps, and this version of the app
use_app() {
	local apps="$work/$1/apps" path
	rm -rf -- "$apps"
	mkdir -p "$apps"
	for path in "$server"/apps/*/; do
		path=${path%/}
		[ "${path##*/}" = "$app" ] || ln -s "$path" "$apps/${path##*/}"
	done
	ln -s "$2" "$apps/$app"
}

# setup <installation> <app folder>
setup() {
	mkdir -p "$work/$1/config" "$work/$1/data"
	use_app "$1" "$2"
	touch "$work/$1/config/CAN_INSTALL"
	cat > "$work/$1/config/apps.config.php" <<-PHP
		<?php
		\$CONFIG = ['apps_paths' => [['path' => '$work/$1/apps', 'url' => '/apps', 'writable' => false]]];
	PHP
	occ "$1" maintenance:install --database=sqlite --database-name=nextcloud --admin-user=admin --admin-pass="$(php -r 'echo bin2hex(random_bytes(16));')" --data-dir="$work/$1/data"
	occ "$1" app:enable --force "$app"
}

# schema <installation>: the app's tables as JSON; fails when there are none
schema() {
	# shellcheck disable=SC2016 # PHP's variables, not the shell's
	occ "$1" db:schema:export --output=json | php -r '
		$schema = json_decode(stream_get_contents(STDIN), true, flags: JSON_THROW_ON_ERROR);
		$tables = array_filter($schema, static fn (string $name): bool => str_starts_with($name, "oc_ids_"), ARRAY_FILTER_USE_KEY);
		if ($tables === []) {
			fwrite(STDERR, "The app has no tables.\n");
			exit(1);
		}
		echo json_encode($tables, JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), "\n";
	'
}

echo "Installing the old version, then upgrading it"
setup upgraded "$old"
use_app upgraded "$new"
# The version may not have been raised yet: an old number runs the new migrations anyway.
occ upgraded config:app:set "$app" installed_version --value=0.0.1
occ upgraded upgrade
schema upgraded > "$work/upgraded.json"

echo "Installing the new version"
setup fresh "$new"
schema fresh > "$work/fresh.json"

if ! diff -u --label 'after an upgrade' --label 'after a new installation' "$work/upgraded.json" "$work/fresh.json"; then
	message='Upgrading the app and installing it give different tables. Put schema changes into a new migration and leave the released ones as they are (ARCHITECTURE.md, "Released migrations never change").'
	[ -z "${GITHUB_ACTIONS:-}" ] || echo "::error::$message"
	echo "$message" >&2
	exit 1
fi
echo "Both have the same $(grep -c '^    "oc_ids_' "$work/fresh.json") tables."
