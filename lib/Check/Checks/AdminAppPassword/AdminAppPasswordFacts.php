<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Check\Checks\AdminAppPassword;

use OCA\IntrusionDetection\Detection\CommonFacts;
use OCA\IntrusionDetection\Detection\FactValues;
use OCA\IntrusionDetection\Detection\IMergeableFacts;

/**
 * What a refused app password of an administrator recorded: the network
 * and the app passwords, by their database ids.
 */
final readonly class AdminAppPasswordFacts implements IMergeableFacts {
	/**
	 * @param ?string $network the /24 or /64 the app password was used from
	 * @param ?int $tokenId the app password last refused; all of them are in {@see CommonFacts::$sessionTokenIds}
	 */
	public function __construct(
		public ?string $network = null,
		public ?int $tokenId = null,
		public CommonFacts $common = new CommonFacts(),
	) {
	}

	/**
	 * @param array<array-key, mixed> $stored
	 */
	public static function fromArray(array $stored): self {
		return new self(
			FactValues::string($stored, 'network'),
			FactValues::int($stored, 'tokenId'),
			CommonFacts::fromArray($stored),
		);
	}

	#[\Override]
	public function toArray(): array {
		return FactValues::recorded([
			'network' => $this->network,
			'tokenId' => $this->tokenId,
		]) + $this->common->toArray();
	}

	public static function merge(self $old, self $new): self {
		return new self(
			$new->network ?? $old->network,
			$new->tokenId ?? $old->tokenId,
			CommonFacts::merge($old->common, $new->common),
		);
	}

	#[\Override]
	public function mergedOnto(array $stored): array {
		return array_replace($stored, self::merge(self::fromArray($stored), $this)->toArray());
	}
}
