<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Admin;

use OCA\IntrusionDetection\Cache\Caches;
use OCA\IntrusionDetection\Check\CheckRegistry;
use OCA\IntrusionDetection\Config\AppSettings;
use OCA\IntrusionDetection\Config\CheckSettings;
use OCA\IntrusionDetection\Config\Prerequisites;
use OCA\IntrusionDetection\Db\BanMapper;
use OCA\IntrusionDetection\Db\StatsMapper;
use OCA\IntrusionDetection\Definition\Category;
use OCA\IntrusionDetection\Definition\CheckDefinition;
use OCA\IntrusionDetection\Detection\DetectionTotals;
use OCA\IntrusionDetection\Learning\LearningService;
use OCA\IntrusionDetection\Perf\GuardTimer;
use OCA\IntrusionDetection\ResponseDefinitions;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IL10N;

/**
 * What intrusion detection is doing right now: the state, the last 24 hours
 * in numbers, the prerequisites and the measured cost. Shown in the status
 * banner of the admin page, in the dashboard widget and by occ.
 *
 * The numbers of the last day and the measured cost are kept for CACHE_TTL
 * seconds in the memory cache (per language, for the category names),
 * since the widget asks every few minutes per administrator; the per-check
 * counts come from the hourly totals. The state, the modes and the setup
 * problems, which an administrator acts on, are read live.
 *
 * @psalm-import-type IntrusionDetectionStatus from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionLearning from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionProblem from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionCategoryCount from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionCost from ResponseDefinitions
 * @psalm-type Measured = array{last24h: array{detections: int, enforced: int, observed: int, blockedAddresses: int, wouldHaveBlocked: int, accounts: int, categories: list<IntrusionDetectionCategoryCount>}, activeBans: int, cost: ?IntrusionDetectionCost}
 */
class StatusService {
	/** The namespace of its memory cache in {@see Caches} */
	public const CACHE = 'status';

	public const STATE_PROTECTING = 'protecting';
	public const STATE_LEARNING = 'learning';
	public const STATE_OFF = 'off';

	/** Above this average guard time the banner points to the likely cause */
	public const SLOW_GUARD_MICROSECONDS = 1000;
	public const CACHE_TTL = 60;

	public function __construct(
		private readonly AppSettings $appSettings,
		private readonly CheckSettings $settings,
		private readonly CheckRegistry $registry,
		private readonly CheckNames $names,
		private readonly LearningService $learning,
		private readonly Prerequisites $prerequisites,
		private readonly BanMapper $bans,
		private readonly DetectionTotals $totals,
		private readonly StatsMapper $stats,
		private readonly GuardTimer $timer,
		private readonly ITimeFactory $timeFactory,
		private readonly SetupProblems $setupProblems,
		private readonly Caches $caches,
	) {
	}

	/**
	 * @return 'protecting'|'learning'|'off'
	 */
	public function state(): string {
		if (!$this->appSettings->isEnabled()) {
			return self::STATE_OFF;
		}
		return $this->learning->isActive() ? self::STATE_LEARNING : self::STATE_PROTECTING;
	}

	/**
	 * @return IntrusionDetectionLearning
	 */
	public function learning(): array {
		$until = $this->learning->until();
		$active = $this->learning->isActive();
		return [
			'active' => $active,
			'until' => $active ? $until : 0,
			'daysLeft' => $active ? $this->learning->daysLeft() : 0,
			'minDays' => LearningService::MIN_DAYS,
			'maxDays' => LearningService::MAX_DAYS,
		];
	}

	/**
	 * @return IntrusionDetectionStatus
	 */
	public function status(IL10N $l): array {
		$modes = ['protect' => 0, 'observe' => 0, 'off' => 0];
		foreach ($this->registry->configurable() as $check) {
			$modes[$this->settings->effectiveMode($check->id)->value]++;
		}
		$measured = $this->recentlyMeasured($l);
		$problems = $this->problems($l, $measured['cost']);
		return [
			'state' => $this->state(),
			'learning' => $this->learning(),
			'checks' => $modes,
			'last24h' => $measured['last24h'],
			'activeBans' => $measured['activeBans'],
			'prerequisites' => [
				'memoryCache' => $this->caches->kind(),
				'mail' => $this->prerequisites->hasMail(),
			],
			'cost' => $measured['cost'],
			'costSampleRate' => GuardTimer::SAMPLE_RATE,
			'problems' => $problems,
		];
	}

	/**
	 * The part of the status that people with read-only access see: whether
	 * the app acts, and the numbers of the last day.
	 *
	 * @return array{state: 'protecting'|'learning'|'off', learning: IntrusionDetectionLearning, last24h: array<string, mixed>, activeBans: int}
	 */
	public function activity(IL10N $l): array {
		$measured = $this->recentlyMeasured($l);
		return [
			'state' => $this->state(),
			'learning' => $this->learning(),
			'last24h' => $measured['last24h'],
			'activeBans' => $measured['activeBans'],
		];
	}

	/**
	 * The numbers of the last day and the measured cost, at most CACHE_TTL old.
	 *
	 * @return Measured
	 */
	private function recentlyMeasured(IL10N $l): array {
		$key = 'status:' . $l->getLanguageCode();
		$measured = $this->caches->shared(self::CACHE)?->get($key);
		if (!is_array($measured) || !is_array($measured['last24h'] ?? null) || !is_int($measured['activeBans'] ?? null)) {
			$measured = $this->measured($l);
			$this->caches->shared(self::CACHE)?->set($key, $measured, self::CACHE_TTL);
		}
		/** @var Measured $measured */
		return $measured;
	}

	/**
	 * The numbers of the last day and the measured cost.
	 *
	 * @return Measured
	 */
	private function measured(IL10N $l): array {
		$now = $this->timeFactory->getTime();
		$since = $now - 86400;

		$enforced = 0;
		$observed = 0;
		/** @var array<string, IntrusionDetectionCategoryCount> $categories */
		$categories = [];
		foreach ($this->totals->perCheck($since) as $checkId => $counts) {
			$enforced += $counts['enforced'];
			$observed += $counts['observed'];
			$category = $this->names->category($checkId);
			$categories[$category->value] ??= ['id' => $category->value, 'name' => $category->label($l), 'enforced' => 0, 'observed' => 0];
			$categories[$category->value]['enforced'] += $counts['enforced'];
			$categories[$category->value]['observed'] += $counts['observed'];
		}

		$cost = $this->timer->summary();
		// Administration changes also name who made or approved them.
		$administration = array_keys(array_filter($this->registry->all(), static fn (CheckDefinition $check): bool => $check->category === Category::Administration));

		return [
			'last24h' => [
				'detections' => $enforced + $observed,
				'enforced' => $enforced,
				'observed' => $observed,
				'blockedAddresses' => $this->stats->bansCreatedSince($since),
				'wouldHaveBlocked' => $this->stats->wouldHaveBlockedSince($since),
				'accounts' => $this->stats->accountsSince($since, $administration),
				'categories' => array_values($categories),
			],
			'activeBans' => $this->bans->countActive($now),
			'cost' => $cost === null ? null : [
				'samples' => $cost['samples'],
				'averageMicroseconds' => round($cost['averageMicroseconds'], 1),
				'maxMicroseconds' => $cost['maxMicroseconds'],
			],
		];
	}

	/**
	 * A slow address check, and the findings of the setup checks.
	 *
	 * @param ?IntrusionDetectionCost $cost
	 * @return list<IntrusionDetectionProblem>
	 */
	private function problems(IL10N $l, ?array $cost): array {
		$problems = [];
		if ($cost !== null && $cost['averageMicroseconds'] > self::SLOW_GUARD_MICROSECONDS) {
			$problems[] = $this->slowGuardsProblem($l);
		}
		array_push($problems, ...$this->setupProblems->problems($l));
		return $problems;
	}

	/**
	 * @return IntrusionDetectionProblem
	 */
	private function slowGuardsProblem(IL10N $l): array {
		return [
			'id' => 'slow_guards',
			'level' => 'warning',
			'title' => $l->t('The address check is slower than expected'),
			'text' => $l->t('On average it takes more than 1 ms per request. A local cache shared by many web servers, many blocks or several enabled blocklists make the check slower when its cache is cold. A distributed cache such as Redis helps most.'),
			'url' => null,
			'urlLabel' => null,
		];
	}
}
