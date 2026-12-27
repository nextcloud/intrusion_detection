<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Learning;

use OCA\IntrusionDetection\Config\CheckSettings;
use OCA\IntrusionDetection\Db\KeyMatch;
use OCA\IntrusionDetection\Db\StatsMapper;
use OCA\IntrusionDetection\Definition\InvalidParamException;
use OCA\IntrusionDetection\Definition\Mode;
use OCA\IntrusionDetection\LoginHistory\LoginHistory;
use OCA\IntrusionDetection\Net\RemoteAddressResolver;
use OCA\IntrusionDetection\Net\SourceKey;
use OCP\AppFramework\Utility\ITimeFactory;

/**
 * The server's own people learning mode would have locked out: the accounts
 * with an accepted login (not refused or left unconfirmed) in a learning
 * period from an address (an IPv6 /64) that a held back detection of the
 * period would have blocked.
 *
 * This is the worst case: when blocking, the safety valve and the addresses
 * of administrators would have spared some of them.
 *
 * An address is taken care of once it is never blocked, or once no check
 * that would have blocked it is set to Protect any more.
 *
 * @psalm-type HeldBack = array{addresses: int, people: array<array-key, array<string, list<string>>>, complete: bool}
 */
class AffectedPeople {
	/** At most this many detections are read for the addresses that would have been blocked */
	public const SCAN_LIMIT = 5000;
	/** At most this many accounts are counted */
	public const ACCOUNTS_LIMIT = 200;
	/** At most this many pairs of an account and an address are read per query */
	private const PAIRS_LIMIT = 2000;
	/** Addresses per login history query */
	private const CHUNK = 500;

	public function __construct(
		private readonly LearningService $learning,
		private readonly StatsMapper $stats,
		private readonly LoginHistory $logins,
		private readonly CheckSettings $settings,
		private readonly RemoteAddressResolver $addresses,
		private readonly ITimeFactory $timeFactory,
	) {
	}

	/**
	 * What learning mode held back in [since, until): how many addresses
	 * would have been blocked, and the accounts that logged in from one of
	 * them, each with these addresses (an IPv4 address or an IPv6 /64) and
	 * the checks that would have blocked them.
	 *
	 * @return HeldBack
	 */
	public function between(int $since, int $until): array {
		$heldBack = $this->stats->heldBackByLearning($since, $until, self::SCAN_LIMIT);
		$checks = [];
		$keys = ['ip' => [], 'net_key' => []];
		foreach ($heldBack['checks'] as $address => $checkIds) {
			$source = SourceKey::tryFromIp((string)$address);
			if ($source !== null) {
				$keys[KeyMatch::address($source)[0]][$source->ipKey] = true;
				$checks[$source->ipKey] = array_values(array_unique([...$checks[$source->ipKey] ?? [], ...$checkIds]));
			}
		}
		$people = [];
		foreach ($keys as $column => $values) {
			foreach (array_chunk(array_map('strval', array_keys($values)), self::CHUNK) as $chunk) {
				foreach ($this->logins->acceptedSourcesBetween($column, new KeyMatch($chunk), $since, $until, self::PAIRS_LIMIT) as [$uid, $key]) {
					if (isset($people[$uid]) || count($people) < self::ACCOUNTS_LIMIT) {
						$people[$uid][$key] = $checks[$key];
					}
				}
			}
		}
		return ['addresses' => count($heldBack['addresses']), 'people' => $people, 'complete' => $heldBack['complete']];
	}

	/**
	 * How many of its own people the server would have locked out in the
	 * running learning period, without those taken care of since.
	 */
	public function now(): int {
		$since = $this->learning->startedAt();
		return $since === 0 ? 0 : count(array_filter($this->between($since, $this->timeFactory->getTime() + 1)['people'], $this->isAtRisk(...)));
	}

	/**
	 * Whether an account would still be locked out from one of its addresses.
	 *
	 * @param array<string, list<string>> $sources the checks by address, as {@see between()} gives them
	 */
	public function isAtRisk(array $sources): bool {
		foreach ($sources as $key => $checkIds) {
			if (!$this->isNeverBlocked((string)$key) && array_filter($checkIds, $this->protects(...)) !== []) {
				return true;
			}
		}
		return false;
	}

	/**
	 * @param string $key an IPv4 address or an IPv6 /64
	 */
	public function isNeverBlocked(string $key): bool {
		$source = SourceKey::tryFromIpKey($key);
		return $source !== null && $this->addresses->isIgnored($source);
	}

	/**
	 * Whether a check acts once learning mode is over.
	 */
	public function protects(string $checkId): bool {
		try {
			return $this->settings->configuredMode($checkId) === Mode::Protect;
		} catch (InvalidParamException) {
			// A check that no longer exists, or that has no mode of its own.
			return false;
		}
	}
}
