<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Explain;

use OCA\IntrusionDetection\Db\Detection;
use OCA\IntrusionDetection\Definition\ResponseType;
use OCP\IL10N;

/**
 * What the checks' advice for administrators shares ({@see IAdvisesAdmin}):
 * whether a response really ran, and the words about an attacking address
 * and about an account whose password someone knows.
 */
final class AdminAdvice {
	private function __construct() {
	}

	/**
	 * Whether the response ran: not only selected, observed, failed,
	 * unavailable or not needed.
	 */
	public static function did(Detection $detection, ResponseType $response): bool {
		return self::action($detection, $response) !== null;
	}

	/**
	 * The account the detection is about, as the explanation names it. It is
	 * gone from the detections of a deleted account.
	 */
	public static function account(Detection $detection, IL10N $l): string {
		return $detection->getUid() ?? $l->t('the account holder');
	}

	/**
	 * For an attack from outside in which no login succeeded.
	 */
	public static function address(Detection $detection, IL10N $l): string {
		if (!$detection->isEnforced()) {
			return $l->t('Nextcloud only watched. If you do not know the address, block it on the Blocks tab.');
		}
		$ban = self::action($detection, ResponseType::Ban);
		if ($ban !== null) {
			return self::spared($ban) === 0
				? $l->t('Nothing to do: the address was blocked.')
				: $l->t('Not every address was blocked. If the attack goes on, block the others on the Blocks tab.');
		}
		foreach ($detection->getActionList() as $action) {
			if ($action['type'] === ResponseType::Ban->value && self::counted($action, 'lure') > 0) {
				return $l->t('Another website or an email may have caused the request, so the address was not blocked. Look into it if it happens again.');
			}
		}
		return $l->t('The address was not blocked. Find out who uses it, and block it on the Blocks tab if you do not know it.');
	}

	/**
	 * For a login with the right password that may not have been the account
	 * holder's.
	 */
	public static function passwordKnown(Detection $detection, IL10N $l): string {
		$account = self::account($detection, $l);
		return self::did($detection, ResponseType::ForcePasswordChange)
			? $l->t('Ask %s whether this was them, for example by phone. If not, someone knows their password; they must choose a new one at the next login.', [$account])
			: $l->t('Ask %s whether this was them, for example by phone. If not, someone knows their password and they need a new one.', [$account]);
	}

	/**
	 * @return ?array{type: string, enforced: bool, ref?: mixed, note?: string}
	 */
	private static function action(Detection $detection, ResponseType $response): ?array {
		foreach ($detection->getActionList() as $action) {
			if ($action['type'] === $response->value && $action['enforced'] && ($action['note'] ?? null) === null) {
				return $action;
			}
		}
		return null;
	}

	/**
	 * How many addresses a block spared.
	 *
	 * @param array{type: string, enforced: bool, ref?: mixed, note?: string} $action
	 */
	private static function spared(array $action): int {
		return self::counted($action, 'skipped') + self::counted($action, 'lure') + self::counted($action, 'trusted') + self::counted($action, 'proxy');
	}

	/**
	 * @param array{type: string, enforced: bool, ref?: mixed, note?: string} $action
	 */
	private static function counted(array $action, string $what): int {
		$counts = is_array($action['ref'] ?? null) ? ($action['ref']['counts'] ?? null) : null;
		return is_array($counts) && is_int($counts[$what] ?? null) ? $counts[$what] : 0;
	}
}
