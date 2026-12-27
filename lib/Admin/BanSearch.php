<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Admin;

use OCA\IntrusionDetection\Address\AddressResolver;
use OCA\IntrusionDetection\Check\CheckRegistry;
use OCA\IntrusionDetection\Db\Ban;
use OCA\IntrusionDetection\Db\BanFilter;
use OCA\IntrusionDetection\Net\SourceKey;
use OCA\IntrusionDetection\Response\BanService;
use OCP\IL10N;

/**
 * Reads what an administrator typed into the search box of the blocks: an
 * address or its beginning, a reference or its beginning, or a part of the
 * name of a check. Input that could be several of them looks for each.
 */
class BanSearch {
	public const MAX_LENGTH = 64;
	/** Shorter beginnings of a reference would match too much */
	private const MIN_REFERENCE = 3;

	public function __construct(
		private readonly CheckRegistry $registry,
		private readonly CheckNames $names,
	) {
	}

	/**
	 * A whole address finds the blocks that cover it, also those of its network.
	 */
	public function filter(string $query, IL10N $l): BanFilter {
		$query = mb_substr(trim($query), 0, self::MAX_LENGTH);
		$source = SourceKey::tryFromIp(explode('/', $query, 2)[0]);
		if ($source !== null) {
			return new BanFilter(banKeys: AddressResolver::banKeys($source));
		}
		$address = preg_match('/^[0-9a-f.:]{2,}$/i', $query) === 1 && strpbrk($query, '.:') !== false;
		$reference = Ban::normaliseReference($query);
		$length = strlen($reference);
		return new BanFilter(
			cidrPrefix: $address ? strtolower($query) : null,
			referencePrefix: $length >= self::MIN_REFERENCE && $length <= 8 && strspn($reference, BanService::REFERENCE_CHARS) === $length ? $reference : null,
			checkIds: $this->checks($query, $l),
		);
	}

	/**
	 * @return list<string>
	 */
	private function checks(string $query, IL10N $l): array {
		if (mb_strlen($query) < 2) {
			return [];
		}
		$found = [];
		foreach ($this->registry->all() as $check) {
			if ($check->id === $query || mb_stripos($this->names->name($check->id, $l), $query) !== false) {
				$found[] = $check->id;
			}
		}
		return $found;
	}
}
