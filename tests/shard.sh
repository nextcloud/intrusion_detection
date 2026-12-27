#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The parts the CI runs the PHPUnit tests in, side by side.
#
#   tests/shard.sh --list               the names of all parts, as JSON
#   tests/shard.sh "Integration 2/4"    the test files of one part
#
# A new test file belongs to a part by itself: tests/Unit is one part, and
# the files of tests/Integration are dealt out in turn.
# tests/Unit/ShardTest.php checks that no test file is left out.

set -euo pipefail

integration_parts=4

cd "$(dirname "$0")"
self="$PWD/$(basename "$0")"

if [ "${1:-}" = '--list' ]; then
	names='"Unit"'
	for part in $(seq "$integration_parts"); do
		names+=",\"Integration $part/$integration_parts\""
	done
	echo "[$names]"
	exit
fi

if [ "${1:-}" = 'Unit' ]; then
	echo "$PWD/Unit"
	exit
fi

if [[ ! "${1:-}" =~ ^Integration\ ([1-9][0-9]*)/([1-9][0-9]*)$ ]] || [ "${BASH_REMATCH[2]}" -ne "$integration_parts" ] || [ "${BASH_REMATCH[1]}" -gt "$integration_parts" ]; then
	echo "Unknown part \"${1:-}\", there are: $("$self" --list)" >&2
	exit 1
fi

find "$PWD/Integration" -name '*Test.php' | LC_ALL=C sort | awk -v part="${BASH_REMATCH[1]}" -v parts="$integration_parts" 'NR % parts == part % parts'
