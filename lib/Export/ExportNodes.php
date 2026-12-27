<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Export;

use OCA\IntrusionDetection\State\AppState;
use OCP\IConfig;

/**
 * What each server of a cluster last wrote of the firewall export, one
 * ids_state row per server: the files are in a local folder, so that one
 * server wrote them says nothing about the others.
 *
 * A server is known by its host name, or by `intrusion_detection.export_node`
 * in config.php. Containers get a new host name whenever they are created: a
 * new one finds no row, writes its files, and the row of the old one is
 * forgotten after RETENTION. A fixed name avoids that, and servers that
 * share one export folder should share one name.
 */
class ExportNodes {
	/** The ids_state rows: this and a hash of the server's name. Versions before had one row for all servers, named without the slash. */
	public const STATE_PREFIX = 'firewall_export';
	public const CONFIG_KEY = 'intrusion_detection.export_node';
	/** A server that did not run the export, or block an address, for this long is forgotten */
	public const RETENTION = 2 * 86400;
	/** How often a server writes that it is there while nothing changes */
	public const REFRESH = 3600;
	/** Without a run for this long the files of a server miss newer blocks */
	public const BEHIND = 2 * self::REFRESH;
	private const MAX_NAME = 100;

	private bool $seen = false;

	public function __construct(
		private readonly AppState $state,
		private readonly IConfig $config,
	) {
	}

	/**
	 * The name of this server.
	 */
	public function name(): string {
		$name = trim($this->config->getSystemValueString(self::CONFIG_KEY, ''));
		if ($name === '') {
			$name = (string)gethostname();
		}
		return $name === '' ? 'server' : mb_strcut(mb_scrub($name), 0, self::MAX_NAME);
	}

	/**
	 * The state of this server, as the exporter stored it.
	 *
	 * @return array<array-key, mixed>
	 */
	public function own(): array {
		return $this->state->getJson($this->key());
	}

	/**
	 * @param array<array-key, mixed> $state
	 */
	public function save(array $state, int $now): void {
		$state['name'] = $this->name();
		$state['seen_at'] = $now;
		$this->state->setJson($this->key(), $state);
	}

	/**
	 * Remember a server that handles blocks, also when the export never ran
	 * on it, so that the admin page can tell. One read per request that
	 * blocks an address, and a write at most every REFRESH seconds.
	 */
	public function seen(int $now): void {
		if ($this->seen) {
			return;
		}
		$this->seen = true;
		$state = $this->own();
		if (self::int($state, 'seen_at') === null || $state['seen_at'] <= $now - self::REFRESH) {
			$this->save($state, $now);
		}
	}

	/**
	 * Every server seen within RETENTION, by name.
	 *
	 * @return list<ExportNode>
	 */
	public function all(int $now): array {
		$nodes = [];
		foreach ($this->stored() as $state) {
			$name = $state['name'] ?? null;
			if (!is_string($name) || !self::isFresh($state, $now)) {
				continue;
			}
			$ran = self::int($state, 'run_at');
			$nodes[] = new ExportNode(
				$name,
				self::int($state, 'last_write_at'),
				$ran,
				is_string($state['error'] ?? null) ? $state['error'] : null,
				self::int($state, 'error_at'),
				self::int($state, 'entries') ?? 0,
				$ran === null || $ran < $now - self::BEHIND,
			);
		}
		usort($nodes, static fn (ExportNode $a, ExportNode $b): int => strnatcasecmp($a->name, $b->name));
		return $nodes;
	}

	/**
	 * Forget the servers not seen for RETENTION, and the state versions
	 * before kept for all servers together.
	 */
	public function forget(int $now): void {
		$names = [];
		foreach ($this->stored() as $key => $state) {
			if ($key === '' || !self::isFresh($state, $now)) {
				$names[] = self::STATE_PREFIX . $key;
			}
		}
		if ($names !== []) {
			$this->state->deleteNames($names);
		}
	}

	/**
	 * @param array<array-key, mixed> $state
	 */
	private static function isFresh(array $state, int $now): bool {
		return (self::int($state, 'seen_at') ?? 0) >= $now - self::RETENTION;
	}

	/**
	 * @return array<string, array<array-key, mixed>> by the rest of the row name
	 */
	private function stored(): array {
		$stored = [];
		foreach ($this->state->getPrefixed(self::STATE_PREFIX) as $key => $value) {
			$decoded = json_decode($value, true);
			$stored[(string)$key] = is_array($decoded) ? $decoded : [];
		}
		return $stored;
	}

	/**
	 * @param array<array-key, mixed> $state
	 */
	private static function int(array $state, string $key): ?int {
		return is_int($state[$key] ?? null) ? $state[$key] : null;
	}

	private function key(): string {
		return self::STATE_PREFIX . '/' . substr(hash('sha256', $this->name()), 0, 32);
	}
}
