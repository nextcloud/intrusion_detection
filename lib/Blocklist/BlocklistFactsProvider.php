<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Blocklist;

use OCA\IntrusionDetection\Address\AddressCache;
use OCA\IntrusionDetection\Address\AddressFacts;
use OCA\IntrusionDetection\Address\IAddressFactsProvider;
use OCA\IntrusionDetection\Blocklist\Db\BlocklistRangeMapper;
use OCA\IntrusionDetection\Check\Checks\BlocklistMatch\BlocklistMatch;
use OCA\IntrusionDetection\Check\Checks\RiskyNetwork\RiskyNetwork;
use OCA\IntrusionDetection\Config\AppSettings;
use OCA\IntrusionDetection\Config\CheckSettings;
use OCA\IntrusionDetection\Net\RangeCodec;
use OCA\IntrusionDetection\Net\SourceKey;
use OCP\AppFramework\Utility\ITimeFactory;
use Psr\Log\LoggerInterface;

/**
 * What the downloaded lists say about an address, for its verdict.
 *
 * Runs only when a verdict is resolved (a cold cache), with one query for
 * all enabled lists that have a synced version, an index lookup per list
 * (for IPv6 it asks for the whole /64 the verdict is cached for, and only
 * when lists split the /64 once more for the address itself). Which version
 * of each list is in use is kept in the memory cache with the verdicts:
 * switching a list to another version drops both.
 * - a blocklist in Protect (and the check in Protect) refuses the address,
 *   with the list's reference;
 * - a blocklist in Observe, or any blocklist while the check only observes,
 *   adds the attribute `list:<id>`;
 * - a network attribute list adds `hosting` or `tor`, and `net:<id>`.
 *
 * Blocklists are skipped entirely while the blocklist check is off, network
 * attribute lists while neither the hosting and Tor check runs nor the
 * address risk score is on: then nothing reads their attributes.
 *
 * Matches of all lists are counted per list and day ({@see BlocklistMatches}).
 * Counting happens here, on resolve, so it costs nothing on requests with a
 * cached verdict: an address is counted about once per verdict lifetime
 * ({@see AddressCache::OK_TTL}, and again after every block or list change),
 * not once per request. Without a memory cache every request resolves, so
 * nothing is counted then, to avoid a database write per request.
 */
class BlocklistFactsProvider implements IAddressFactsProvider {
	/** The versions of the lists in the {@see AddressCache} */
	private const VERSIONS = 'list-versions';

	public function __construct(
		private readonly SourceRepository $sources,
		private readonly StateStore $states,
		private readonly BlocklistRangeMapper $ranges,
		private readonly BlocklistMatches $matches,
		private readonly AppSettings $appSettings,
		private readonly CheckSettings $settings,
		private readonly AddressCache $addressCache,
		private readonly ITimeFactory $timeFactory,
		private readonly LoggerInterface $logger,
	) {
	}

	#[\Override]
	public function facts(SourceKey $source): AddressFacts {
		try {
			return $this->lookup($source);
		} catch (\Throwable $e) {
			// A broken list must not take the ban lookup of the same verdict down with it.
			$this->logger->error('Intrusion detection could not look an address up in the blocklists', ['exception' => $e]);
			return new AddressFacts();
		}
	}

	private function lookup(SourceKey $source): AddressFacts {
		$enabled = $this->sources->enabled();
		if ($enabled === []) {
			return new AddressFacts();
		}
		$versions = $this->addressCache->remember(self::VERSIONS, $this->versions(...));
		$mode = null;
		$attributesUsed = null;
		$lists = [];
		$lookUp = [];
		foreach ($enabled as $list) {
			$version = $versions[$list->id] ?? null;
			if ($version === null) {
				continue;
			}
			if ($list->isDeny()) {
				$mode ??= $this->settings->modeState(BlocklistMatch::ID);
				if (!$mode->runs()) {
					continue;
				}
			} else {
				$attributesUsed ??= $this->settings->modeState(RiskyNetwork::ID)->runs() || $this->appSettings->riskEnabled();
				if (!$attributesUsed) {
					continue;
				}
			}
			$lists[] = $list;
			$lookUp[$list->id] = $version;
		}
		[$listed, $perAddress] = $this->listed($lookUp, $source);
		$now = $this->timeFactory->getTime();
		$denyUntil = 0;
		$reference = '';
		$attributes = [];
		$matched = [];
		foreach ($lists as $list) {
			if (!isset($listed[$list->id])) {
				continue;
			}
			$matched[] = $list->id;
			if (!$list->isDeny()) {
				$attributes[] = $list->attribute();
				$attributes[] = $list->networkAttribute();
				continue;
			}
			if ($list->isProtect() && $mode !== null && $mode->acts()) {
				if ($denyUntil === 0) {
					$denyUntil = $now + AddressCache::OK_TTL;
					$reference = $this->sources->reference($list->id);
				}
			} else {
				$attributes[] = $list->attribute();
			}
		}
		if ($matched !== []) {
			$this->count($matched, $source, $now);
		}
		return new AddressFacts($denyUntil, $reference, array_values(array_unique($attributes)), $perAddress);
	}

	/**
	 * Which lists contain the address, and whether that holds for this
	 * address only, not for its whole /64.
	 *
	 * @param array<string, int> $versions by list id
	 * @return array{array<string, true>, bool}
	 */
	private function listed(array $versions, SourceKey $source): array {
		$hex = RangeCodec::addressHex($source);
		if ($source->family !== 6) {
			return [$this->containing($versions, $source->family, $hex), false];
		}
		$slash64 = RangeCodec::parse($source->ipKey);
		$listed = [];
		$split = [];
		foreach ($this->ranges->lastStartingAtOrBefore($versions, 6, $slash64['end']) as $id => $range) {
			if (strcmp($range['end'], $slash64['start']) < 0) {
				continue;
			}
			if (strcmp($range['start'], $slash64['start']) <= 0 && strcmp($range['end'], $slash64['end']) >= 0) {
				$listed[$id] = true;
			} else {
				// The list has only a part of the /64: the answer depends on the address.
				$split[$id] = $versions[$id];
			}
		}
		return [$listed + $this->containing($split, 6, $hex), $split !== []];
	}

	/**
	 * @param array<string, int> $versions by list id
	 * @return array<string, true> the lists with a range that contains the address
	 */
	private function containing(array $versions, int $family, string $hex): array {
		$ranges = $this->ranges->lastStartingAtOrBefore($versions, $family, $hex);
		return array_map(static fn (): bool => true, array_filter($ranges, static fn (array $range): bool => strcmp($range['end'], $hex) >= 0));
	}

	/**
	 * @return array<string, int> the version in use of every synced list
	 */
	private function versions(): array {
		return array_filter(array_map(static fn (ListState $state): ?int => $state->version, $this->states->all()), static fn (?int $version): bool => $version !== null);
	}

	/**
	 * @param list<string> $listIds
	 */
	private function count(array $listIds, SourceKey $source, int $now): void {
		if (!$this->addressCache->isAvailable()) {
			return;
		}
		foreach ($listIds as $id) {
			try {
				$this->matches->record($id, $source, $now);
			} catch (\Throwable $e) {
				$this->logger->error('Intrusion detection could not count a blocklist match', ['exception' => $e]);
			}
		}
	}
}
