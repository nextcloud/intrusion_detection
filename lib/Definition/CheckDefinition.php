<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Definition;

use OCP\IL10N;

/**
 * Everything the app knows about one check, apart from how it detects.
 *
 * The registry of these definitions is the single source of truth for the
 * config lexicon, validation in the admin API and occ, the admin page and the
 * explanation texts.
 */
final class CheckDefinition {
	/** How often a user is told about detections of a check, in seconds, unless it says otherwise */
	public const USER_ALERT_INTERVAL = 3600;
	/** How many addresses or accounts of a check the administrators are told about one by one, per hour */
	public const ADMIN_ALERTS = 5;
	/** The same where each detection names an account or a decoy that needs help, and an attacker first needs a password or a secret */
	public const VICTIM_ALERTS = 50;

	/** @var array<string, ParamDefinition> */
	private array $paramsByName = [];

	/**
	 * @param list<ParamDefinition> $params
	 * @param list<ResponseType> $responses the responses an admin can choose for this check
	 * @param list<ResponseType> $defaultResponses
	 * @param list<DataKind> $stores
	 * @param list<Requirement> $requirements
	 * @param \Closure(IL10N): CheckTexts $texts
	 * @param bool $honoursLure another site's page can trigger the check, so a detection from a lure (a
	 *                          request a browser made for another site's page or an email) does not block the
	 *                          address of the request
	 * @param bool $trustedLoginsExempt an address an administrator logged in from recently is not blocked;
	 *                                  false for checks no client's mistake can trigger
	 * @param bool $confirmedLoginsExempt the check is about one account, and an address that account
	 *                                    confirmed a login from recently is not blocked
	 * @param int $userAlertInterval the affected user is told about this check at most once per this many seconds
	 * @param int $adminAlerts the administrators get at most this many single notifications about the check per
	 *                         hour; further addresses or accounts share one
	 * @param ?int $accountAlerts another limit, counted apart, for the check's detections that name an account
	 * @param ?DigestSection $digestSection the digest section that lists the check's detections
	 * @param list<string> $globals global settings that belong to the check: a write of one passes the
	 *                              check's own validation of its parameters too
	 * @param bool $heldByLock with the config.php lock, the check runs in Protect with its default responses, whatever is stored
	 */
	public function __construct(
		public readonly string $id,
		public readonly Category $category,
		public readonly Mode $defaultMode,
		public readonly Severity $severity,
		public readonly array $params,
		public readonly array $responses,
		public readonly array $defaultResponses,
		public readonly CostClass $cost,
		public readonly array $stores,
		private readonly \Closure $texts,
		public readonly bool $sendsData = false,
		public readonly array $requirements = [],
		public readonly bool $internal = false,
		public readonly bool $actsWhileLearning = false,
		public readonly bool $simulatable = false,
		public readonly bool $honoursLure = false,
		public readonly bool $trustedLoginsExempt = true,
		public readonly bool $confirmedLoginsExempt = false,
		public readonly int $userAlertInterval = self::USER_ALERT_INTERVAL,
		public readonly ?DigestSection $digestSection = null,
		public readonly array $globals = [],
		public readonly bool $heldByLock = false,
		public readonly int $adminAlerts = self::ADMIN_ALERTS,
		public readonly ?int $accountAlerts = null,
	) {
		if (!preg_match('/^[a-z][a-z0-9_]{2,31}$/', $id)) {
			throw new \InvalidArgumentException('Invalid check id: ' . $id);
		}
		foreach ($params as $param) {
			if (isset($this->paramsByName[$param->name])) {
				throw new \InvalidArgumentException('Duplicate parameter ' . $param->name . ' in ' . $id);
			}
			$this->paramsByName[$param->name] = $param;
		}
		foreach ($defaultResponses as $response) {
			if (!in_array($response, $responses, true)) {
				throw new \InvalidArgumentException('Default response ' . $response->value . ' of ' . $id . ' is not an allowed response');
			}
		}
	}

	public function param(string $name): ParamDefinition {
		return $this->paramsByName[$name] ?? throw new InvalidParamException('unknown_param', ['param' => $name]);
	}

	public function hasParam(string $name): bool {
		return isset($this->paramsByName[$name]);
	}

	public function allowsResponse(ResponseType $response): bool {
		return in_array($response, $this->responses, true);
	}

	/**
	 * Whether every response this check can have is a notification. Such a
	 * check blocks nothing, so it acts during learning mode as well.
	 */
	public function onlyNotifies(): bool {
		if ($this->responses === []) {
			return false;
		}
		foreach ($this->responses as $response) {
			if (!$response->isNotification()) {
				return false;
			}
		}
		return true;
	}

	public function texts(IL10N $l): CheckTexts {
		return ($this->texts)($l);
	}
}
