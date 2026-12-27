<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Admin;

use OCA\IntrusionDetection\AppInfo\Application;
use OCA\IntrusionDetection\Cache\Caches;
use OCA\IntrusionDetection\Check\CheckRegistry;
use OCA\IntrusionDetection\Config\AppSettings;
use OCA\IntrusionDetection\Config\CheckSettings;
use OCA\IntrusionDetection\Config\UserKeys;
use OCA\IntrusionDetection\Db\StatsMapper;
use OCA\IntrusionDetection\Definition\Category;
use OCA\IntrusionDetection\Learning\AffectedPeople;
use OCA\IntrusionDetection\Learning\LearningService;
use OCA\IntrusionDetection\ResponseDefinitions;
use OCA\IntrusionDetection\State\AppState;
use OCP\App\IAppManager;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\Config\IUserConfig;
use OCP\IL10N;
use OCP\IUserManager;

/**
 * The recap of a learning period, on the overview of the admin page: of the
 * running one, updated as detections arrive, or of the one that ended last.
 * It is built from what the app keeps anyway:
 *
 * - attempts: the hits of the detections of attack checks (all but those
 *   Nextcloud raises itself and administration changes) created in the
 *   period, and their different addresses;
 * - the top attack: the attack check with the most hits;
 * - would have blocked: the addresses of detections that learning mode
 *   held back and whose block was not carried out
 *   ({@see StatsMapper::heldBackByLearning()});
 * - own people: the accounts that logged in from one of these addresses,
 *   with the address and the checks, and whether an administrator took care
 *   of it since ({@see AffectedPeople}).
 *
 * The recap of the running period stays until the period ends. Then each
 * administrator sees it until they close it, for at most SHOW_DAYS; a new
 * learning period replaces it. Nothing is recorded for it but when the
 * period ended ({@see LearningService::lastPeriod()}) and which recap an
 * administrator closed. The figures are kept in the memory cache for
 * CACHE_TTL seconds, those of the running period for LIVE_CACHE_TTL;
 * what an administrator took care of is read live.
 *
 * @psalm-import-type IntrusionDetectionLearningRecap from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionRecapAccount from ResponseDefinitions
 * @psalm-type Figures = array{start: int, attacks: array<string, int>, addresses: int, wouldHaveBlocked: int, people: array<array-key, array<string, list<string>>>, complete: bool}
 */
class LearningRecap {
	/** The namespace of its memory cache in {@see Caches} */
	public const CACHE = 'learning_recap';
	public const CACHE_TTL = 600;
	public const LIVE_CACHE_TTL = 60;
	/** The recap is shown this long after the period ended */
	public const SHOW_DAYS = 14;
	/** At most this many of the administrators' own people are named */
	public const ACCOUNTS_SHOWN = 20;
	/** At most this many addresses are listed for each of them */
	public const SOURCES_SHOWN = 5;
	/** The app that edits the brute-force allowlist, whose addresses are never blocked */
	private const ALLOWLIST_APP = 'bruteforcesettings';
	/** Checks of these categories are no attacks */
	private const NOT_ATTACKS = [Category::Internal, Category::Administration];

	public function __construct(
		private readonly LearningService $learning,
		private readonly StatsMapper $stats,
		private readonly AffectedPeople $affected,
		private readonly CheckNames $names,
		private readonly CheckRegistry $registry,
		private readonly CheckSettings $checks,
		private readonly AppSettings $settings,
		private readonly AppState $state,
		private readonly IUserConfig $userConfig,
		private readonly IUserManager $userManager,
		private readonly IAppManager $appManager,
		private readonly ITimeFactory $timeFactory,
		private readonly Caches $caches,
	) {
	}

	/**
	 * The recap of the running learning period, or the one of the last
	 * period while the administrator has not closed it; null when there is
	 * none to show.
	 *
	 * @return ?IntrusionDetectionLearningRecap
	 */
	public function forAdmin(string $uid, IL10N $l): ?array {
		if ($this->learning->isActive()) {
			$start = $this->learning->startedAt();
			$now = $this->timeFactory->getTime();
			// Up to and including this second: a detection shows as soon as it is there.
			return $start === 0 ? null : $this->present($this->figures('live:' . $start, self::LIVE_CACHE_TTL, $start, $now + 1), $this->learning->until(), max(1, (int)round(($now - $start) / 86400)), true, $l);
		}
		$period = $this->shown();
		if ($period === null || $this->userConfig->getValueInt($uid, Application::APP_ID, UserKeys::LEARNING_RECAP_CLOSED, lazy: true) >= $period[1]) {
			return null;
		}
		[$start, $end] = $period;
		return $this->present($this->figures('ended:' . $end, self::CACHE_TTL, $start, $end), $end, max(1, (int)round(($end - $start) / 86400)), false, $l);
	}

	/**
	 * Close the recap of the last period for one administrator.
	 */
	public function close(string $uid): void {
		$period = $this->learning->lastPeriod();
		if ($period !== null) {
			$this->userConfig->setValueInt($uid, Application::APP_ID, UserKeys::LEARNING_RECAP_CLOSED, $period[1], lazy: true);
		}
	}

	/**
	 * The ended period whose recap is shown, or null.
	 *
	 * @return ?array{0: int, 1: int}
	 */
	private function shown(): ?array {
		$period = $this->learning->lastPeriod();
		if ($period === null || $this->timeFactory->getTime() - $period[1] > self::SHOW_DAYS * 86400) {
			return null;
		}
		return $period;
	}

	/**
	 * What the checks saw in [start, end), from the memory cache.
	 *
	 * @return Figures
	 */
	private function figures(string $key, int $ttl, int $start, int $end): array {
		$figures = $this->caches->shared(self::CACHE)?->get($key);
		if (!is_array($figures) || ($figures['start'] ?? null) !== $start) {
			$attacks = array_filter(
				$this->stats->hitsPerCheckBetween($start, $end),
				fn (int $hits, string $checkId): bool => $hits > 0 && !in_array($this->names->category($checkId), self::NOT_ATTACKS, true),
				ARRAY_FILTER_USE_BOTH,
			);
			uksort($attacks, static fn (string $a, string $b): int => [$attacks[$b], $a] <=> [$attacks[$a], $b]);
			$heldBack = $this->affected->between($start, $end);
			$figures = [
				'start' => $start,
				'attacks' => $attacks,
				'addresses' => $this->stats->addressesBetween(array_map('strval', array_keys($attacks)), $start, $end),
				'wouldHaveBlocked' => $heldBack['addresses'],
				'people' => $heldBack['people'],
				'complete' => $heldBack['complete'],
			];
			$this->caches->shared(self::CACHE)?->set($key, $figures, $ttl);
		}
		/** @var Figures $figures */
		return $figures;
	}

	/**
	 * @param Figures $figures
	 * @return IntrusionDetectionLearningRecap
	 */
	private function present(array $figures, int $end, int $days, bool $live, IL10N $l): array {
		$start = $figures['start'];
		$top = array_key_first($figures['attacks']);
		$atRisk = array_filter($figures['people'], $this->affected->isAtRisk(...));
		$accounts = [];
		foreach ($figures['people'] as $uid => $sources) {
			$uid = (string)$uid;
			$accounts[] = ['uid' => $uid, 'displayName' => $this->userManager->getDisplayName($uid) ?? $uid, 'handled' => !isset($atRisk[$uid]), 'sources' => $sources];
		}
		// Who still needs a decision comes first when not everyone is named; else the order stays while the administrator decides.
		$byDecision = count($accounts) > self::ACCOUNTS_SHOWN;
		usort($accounts, static fn (array $a, array $b): int => ($byDecision ? $a['handled'] <=> $b['handled'] : 0) ?: strnatcasecmp($a['displayName'], $b['displayName']) ?: strcmp($a['uid'], $b['uid']));

		return [
			'live' => $live,
			'startedAt' => $start,
			'endedAt' => $end,
			'days' => $days,
			'first' => $start === $this->state->getInt(AppState::INSTALLED_AT),
			'attempts' => array_sum($figures['attacks']),
			'addresses' => $figures['addresses'],
			'topAttack' => $top === null ? null : [
				'checkId' => $top,
				'name' => $this->names->name($top, $l),
				'summary' => $this->names->summary($top, $l),
				'attempts' => $figures['attacks'][$top],
			],
			'wouldHaveBlocked' => $figures['wouldHaveBlocked'],
			'ownPeople' => count($accounts),
			'handled' => count($accounts) - count($atRisk),
			'accounts' => array_map(fn (array $account): array => $this->account($account, $l), array_slice($accounts, 0, self::ACCOUNTS_SHOWN)),
			'canAllowlist' => $this->appManager->isEnabledForUser(self::ALLOWLIST_APP),
			'complete' => $figures['complete'] && $start >= $this->timeFactory->getTime() - $this->settings->retentionDays() * 86400,
		];
	}

	/**
	 * @param array{uid: string, displayName: string, handled: bool, sources: array<string, list<string>>} $account
	 * @return IntrusionDetectionRecapAccount
	 */
	private function account(array $account, IL10N $l): array {
		$sources = [];
		foreach (array_slice($account['sources'], 0, self::SOURCES_SHOWN, true) as $address => $checkIds) {
			$sources[] = [
				'address' => (string)$address,
				'neverBlocked' => $this->affected->isNeverBlocked((string)$address),
				'checks' => array_map(fn (string $checkId): array => [
					'checkId' => $checkId,
					'name' => $this->names->name($checkId, $l),
					'protects' => $this->affected->protects($checkId),
					'canObserve' => isset($this->registry->configurable()[$checkId]) && !$this->checks->isHeldByLock($checkId),
				], $checkIds),
			];
		}
		return ['sources' => $sources, 'moreSources' => max(0, count($account['sources']) - self::SOURCES_SHOWN)] + $account;
	}
}
