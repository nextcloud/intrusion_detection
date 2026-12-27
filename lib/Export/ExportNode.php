<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Export;

/**
 * One server that writes the firewall export, as the admin page and
 * occ intrusion:status show it.
 */
final class ExportNode {
	/**
	 * @param ?int $lastWriteAt when the files on this server were last written
	 * @param ?int $lastRunAt when the export last ran there, whether or not something had changed; up to {@see ExportNodes::REFRESH} seconds behind
	 * @param ?string $error an {@see ExportException} code
	 * @param bool $behind whether the export did not run there lately, so the files miss newer blocks
	 */
	public function __construct(
		public readonly string $name,
		public readonly ?int $lastWriteAt,
		public readonly ?int $lastRunAt,
		public readonly ?string $error,
		public readonly ?int $errorAt,
		public readonly int $entries,
		public readonly bool $behind,
	) {
	}

	/**
	 * @return array{name: string, lastWriteAt: ?int, lastRunAt: ?int, error: ?string, behind: bool}
	 */
	public function toArray(): array {
		return [
			'name' => $this->name,
			'lastWriteAt' => $this->lastWriteAt,
			'lastRunAt' => $this->lastRunAt,
			'error' => $this->error,
			'behind' => $this->behind,
		];
	}
}
