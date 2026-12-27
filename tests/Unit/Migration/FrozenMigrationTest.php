<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Tests\Unit\Migration;

use PHPUnit\Framework\Attributes\DataProvider;
use Test\TestCase;

/**
 * Migrations that are released, or in use on test servers. A server runs
 * each one once and never looks at it again, so a change to one of them only
 * reaches new installations, and the schemas of both drift apart.
 */
class FrozenMigrationTest extends TestCase {
	/** SHA-256 of the file, by its name. A release adds its new migrations here. */
	private const FROZEN = [
		'Version1000Date20261023000000' => '9f01cf97c71f19971b6484d9167f10aa7593060c1e14bf8bbdc483e697333850',
	];

	#[DataProvider('frozen')]
	public function testAReleasedMigrationIsNotChanged(string $name, string $hash): void {
		$file = __DIR__ . '/../../../lib/Migration/' . $name . '.php';
		$this->assertFileExists($file, $name . ' was deleted, but servers have run it.');
		$this->assertSame(
			$hash,
			hash_file('sha256', $file),
			$name . ' was changed. Servers that have run it will never run it again, so they would miss the change. Undo it, and change the schema in a new migration instead (ARCHITECTURE.md, "Released migrations never change").',
		);
	}

	public static function frozen(): array {
		return array_map(static fn (string $name, string $hash): array => [$name, $hash], array_keys(self::FROZEN), self::FROZEN);
	}
}
