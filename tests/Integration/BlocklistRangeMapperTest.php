<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Tests\Integration;

use OCA\IntrusionDetection\Blocklist\Db\BlocklistRangeMapper;
use OCA\IntrusionDetection\Blocklist\SourceRepository;
use OCP\IDBConnection;
use OCP\Server;
use PHPUnit\Framework\Attributes\Group;

/**
 * A list version is written with multi-row inserts, not one statement per range.
 */
#[Group('DB')]
class BlocklistRangeMapperTest extends IntegrationTestCase {
	public function testManyRangesAreWrittenWithFewStatements(): void {
		$ranges = [];
		for ($i = 0; $i < 12000; $i++) {
			$start = sprintf('%032x', $i * 16);
			$ranges[] = '4' . $start . sprintf('%032x', $i * 16 + 7);
		}
		$mapper = Server::get(BlocklistRangeMapper::class);
		$queries = $this->db->getInner()->getStats()['executed'];
		$mapper->writeVersion('test_list', 3, $ranges);
		$statements = $this->db->getInner()->getStats()['executed'] - $queries;

		$perStatement = $this->db->getDatabaseProvider() === IDBConnection::PLATFORM_SQLITE ? 199 : 1000;
		$this->assertSame(4 + (int)ceil(5000 / $perStatement) * 2 + (int)ceil(2000 / $perStatement), $statements, 'two deletes that look for leftovers per address family, then multi-row inserts per transaction of 5000');
		$this->assertSame(['test_list' => ['start' => sprintf('%032x', 1600), 'end' => sprintf('%032x', 1607)]], $mapper->lastStartingAtOrBefore(['test_list' => 3], 4, sprintf('%032x', 1608)));
		$this->assertSame([], $mapper->lastStartingAtOrBefore(['test_list' => 3], 6, sprintf('%032x', 1608)), 'The other address family');
		$this->assertSame([], $mapper->lastStartingAtOrBefore([], 4, sprintf('%032x', 1608)));
		$this->assertSame(12000, $mapper->deleteVersion('test_list', 3));
	}

	public function testOldVersionsAreDeletedInBatches(): void {
		$mapper = Server::get(BlocklistRangeMapper::class);
		$ranges = [];
		for ($i = 0; $i < 2500; $i++) {
			$ranges[] = '4' . sprintf('%032x', $i * 16) . sprintf('%032x', $i * 16 + 7);
		}
		for ($i = 0; $i < 1000; $i++) {
			$ranges[] = '6' . sprintf('%032x', $i * 16) . sprintf('%032x', $i * 16 + 7);
		}
		foreach ([1, 2, 4] as $version) {
			$mapper->writeVersion('test_list', $version, $ranges);
		}
		$mapper->writeVersion('other_list', 1, array_slice($ranges, 0, 10));

		$queries = $this->db->getInner()->getStats()['executed'];
		$this->assertSame(7000, $mapper->deleteVersionsExcept('test_list', [4]));
		$statements = $this->db->getInner()->getStats()['executed'] - $queries;
		// Per version: 1000 + 1000 + 500 IPv4 and 1000 + 0 IPv6 rows, each with the lookup of where the batch ends.
		$this->assertSame(4 + 2 * 2 * (3 + 2), $statements, 'The three versions and the end of them, then the batches');
		$this->assertSame([0, 0, 3500], array_map(static fn (int $v): int => $mapper->countVersion('test_list', $v), [1, 2, 4]));
		$this->assertSame(10, $mapper->countVersion('other_list', 1));

		$this->assertSame(3500, $mapper->deleteVersionsExcept('test_list', []));
		$this->assertSame(0, $mapper->deleteVersionsExcept('test_list', []));
		$this->assertSame(['other_list'], $mapper->listIds());
	}

	public function testTheMostListsAreLookedUpAtOnce(): void {
		$mapper = Server::get(BlocklistRangeMapper::class);
		$versions = [];
		$expected = [];
		for ($list = 0; $list < SourceRepository::MAX_SOURCES; $list++) {
			$ranges = [];
			for ($i = 1; $i <= 20; $i++) {
				$ranges[] = '4' . sprintf('%032x', $i * 1000 + $list) . sprintf('%032x', $i * 1000 + $list + 7);
			}
			$mapper->writeVersion('list_' . $list, 1, $ranges);
			$mapper->writeVersion('list_' . $list, 2, array_slice($ranges, 0, 10));
			$versions['list_' . $list] = $list % 2 + 1;
			$start = ($list % 2 === 0 ? 15 : 10) * 1000 + $list;
			$expected['list_' . $list] = ['start' => sprintf('%032x', $start), 'end' => sprintf('%032x', $start + 7)];
		}
		$found = $mapper->lastStartingAtOrBefore($versions, 4, sprintf('%032x', 15500));
		ksort($expected);
		ksort($found);
		$this->assertSame($expected, $found);
	}
}
