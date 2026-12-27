<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Db;

/**
 * What a search of the blocks looks for. A block matches when any of the
 * parts matches; without any part, none does.
 */
final class BanFilter {
	/**
	 * @param list<string> $banKeys the keys that block an address
	 * @param list<string> $checkIds
	 */
	public function __construct(
		public readonly array $banKeys = [],
		public readonly ?string $cidrPrefix = null,
		public readonly ?string $referencePrefix = null,
		public readonly array $checkIds = [],
	) {
	}

	public function isEmpty(): bool {
		return $this->banKeys === [] && $this->cidrPrefix === null && $this->referencePrefix === null && $this->checkIds === [];
	}
}
