<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Admin;

use OCA\IntrusionDetection\AdminChange\AdminGrantGate;
use OCA\IntrusionDetection\Audit\AuditLogger;
use OCA\IntrusionDetection\Check\Checks\BreachedPassword\BreachedPasswordDetector;
use OCA\IntrusionDetection\Confirm\SessionConfirmation;
use OCA\IntrusionDetection\Explain\DateFormatter;
use OCA\IntrusionDetection\KnownDevice\KnownDevices;
use OCA\IntrusionDetection\Response\AccountProtection;
use OCA\IntrusionDetection\Response\PasswordChangeService;
use OCA\IntrusionDetection\ResponseDefinitions;
use OCP\IL10N;

/**
 * What the app currently applies to one account, and ending it: shared by
 * the lookup on the admin page and `occ intrusion:user`, so that both see
 * the same and leave the same audit log entries.
 *
 * On the page, an administrator does not end what holds their own account
 * alone ({@see self::refusal()}): whoever knows an administrator's password
 * would otherwise switch off with it what protects the account against
 * exactly that. occ is not held back: whoever can run it controls the
 * server already.
 *
 * @psalm-import-type IntrusionDetectionAccountRestriction from ResponseDefinitions
 */
class AccountRestrictions {
	public const PASSWORD_CHANGE = 'password_change';
	public const PROTECTION = 'protection';
	public const BREACHED_PASSWORD = 'breached_password';
	public const REMEMBERED_DEVICES = 'remembered_devices';
	public const KINDS = [self::PASSWORD_CHANGE, self::PROTECTION, self::BREACHED_PASSWORD, self::REMEMBERED_DEVICES];

	/** With four-eyes approval, another administrator ends what holds one's own account */
	public const REFUSED_FOUR_EYES = 'own_account_four_eyes';
	/** Without it, one's own login must have proved more than the password */
	public const REFUSED_WEAK_LOGIN = 'own_account_weak_login';

	public function __construct(
		private readonly AccountProtection $protection,
		private readonly BreachedPasswordDetector $breach,
		private readonly PasswordChangeService $passwords,
		private readonly KnownDevices $knownDevices,
		private readonly AdminGrantGate $fourEyes,
		private readonly SessionConfirmation $confirmation,
		private readonly DateFormatter $dates,
		private readonly AuditLogger $audit,
	) {
	}

	/**
	 * The state of the account, whether or not anything applies.
	 *
	 * @return array{protection: ?array{uid: string, reason: string, detection_id: ?string, created_at: int, expires_at: int}, breachCheckedAt: ?int, breached: bool, passwordRequiredSince: ?int, devices: int}
	 */
	public function state(string $uid, IL10N $l): array {
		return [
			'protection' => $this->protection->get($uid),
			'breachCheckedAt' => $this->breach->checkedAt($uid),
			'breached' => $this->breach->isBreached($uid),
			'passwordRequiredSince' => $this->passwords->requiredSince($uid),
			'devices' => count($this->knownDevices->forUser($uid, $l)),
		];
	}

	/**
	 * What applies to the account now, for the admin page.
	 *
	 * @param string $actor the administrator who looks
	 * @return list<IntrusionDetectionAccountRestriction>
	 */
	public function present(string $uid, string $actor, IL10N $l): array {
		$state = $this->state($uid, $l);
		$list = [];
		if ($state['passwordRequiredSince'] !== null) {
			$list[] = $this->item($uid, $actor, self::PASSWORD_CHANGE, $l,
				text: $l->t('The account must choose a new password at the next login (required since %s).', [$this->dates->dateTime($state['passwordRequiredSince'])]),
				action: $l->t('End'),
				question: $l->t('No longer require a new password?'),
				ending: $l->t('The account keeps its current password. Do this only when you are sure that nobody else knows it.'),
				since: $state['passwordRequiredSince'],
			);
		}
		if ($state['protection'] !== null) {
			$list[] = $this->item($uid, $actor, self::PROTECTION, $l,
				text: $l->t('Logins with the password need extra confirmation until %s, because someone was guessing it.', [$this->dates->dateTime($state['protection']['expires_at'])]),
				action: $l->t('End'),
				question: $l->t('End the extra protection now?'),
				ending: $l->t('Logins with the password then need no extra confirmation, also those of someone who guessed it. If the attack goes on, the protection can start again.'),
				since: $state['protection']['created_at'],
				until: $state['protection']['expires_at'],
				detectionId: $state['protection']['detection_id'],
			);
		}
		if ($state['breached']) {
			$list[] = $this->item($uid, $actor, self::BREACHED_PASSWORD, $l,
				text: $state['breachCheckedAt'] === null
					? $l->t('The password is on a public list of leaked passwords.')
					: $l->t('The password is on a public list of leaked passwords (checked %s).', [$this->dates->dateTime($state['breachCheckedAt'])]),
				action: $l->t('Check again'),
				question: $l->t('Check the password again?'),
				ending: $l->t('Nextcloud forgets the result and checks the password at the next login. Until then it does not count as leaked.'),
				since: $state['breachCheckedAt'],
			);
		}
		if ($state['devices'] > 0) {
			$list[] = $this->item($uid, $actor, self::REMEMBERED_DEVICES, $l,
				text: $l->n('%n remembered device can confirm logins without asking.', '%n remembered devices can confirm logins without asking.', $state['devices']),
				action: $l->t('Forget'),
				question: $l->t('Forget the remembered devices?'),
				ending: $l->t('Logins from these devices are confirmed like those from any other device. Nobody is logged out.'),
			);
		}
		return $list;
	}

	/**
	 * End one kind of state, with its entry in the audit log.
	 *
	 * @param value-of<self::KINDS> $kind one of KINDS
	 * @param string $actor the administrator, or "occ"
	 * @return int how much was ended: 0 when nothing applied
	 */
	public function end(string $uid, string $kind, string $actor): int {
		switch ($kind) {
			case self::PASSWORD_CHANGE:
				return (int)$this->passwords->clear($uid, $actor);
			case self::PROTECTION:
				return (int)$this->protection->end($uid, $actor);
			case self::REMEMBERED_DEVICES:
				return $this->knownDevices->forgetAll($uid, $actor);
			case self::BREACHED_PASSWORD:
				$known = $this->breach->checkedAt($uid) !== null || $this->breach->isBreached($uid);
				$this->breach->reset($uid);
				if ($known) {
					$this->audit->log('result of the breached password check of %s forgotten (%s)', ['uid' => $uid, 'actor' => $actor]);
				}
				return (int)$known;
			default:
				throw new \InvalidArgumentException('Unknown kind of restriction: ' . $kind);
		}
	}

	/**
	 * Why the administrator may not end this on the page. Only their own
	 * account is held back, and forgetting devices never is, as it makes the
	 * account safer.
	 *
	 * @return ?self::REFUSED_*
	 */
	public function refusal(string $uid, string $kind, string $actor): ?string {
		if ($uid !== $actor || $kind === self::REMEMBERED_DEVICES) {
			return null;
		}
		if ($this->fourEyes->isRequired()) {
			return self::REFUSED_FOUR_EYES;
		}
		return $this->confirmation->isProven($uid) ? null : self::REFUSED_WEAK_LOGIN;
	}

	/**
	 * @param self::REFUSED_* $refusal
	 */
	public static function describeRefusal(string $refusal, IL10N $l): string {
		return $refusal === self::REFUSED_FOUR_EYES
			? $l->t('This is your own account: another administrator must end this.')
			: $l->t('This is your own account: log in with your second factor to end this, or ask another administrator.');
	}

	/**
	 * @param value-of<self::KINDS> $kind
	 * @return IntrusionDetectionAccountRestriction
	 */
	private function item(string $uid, string $actor, string $kind, IL10N $l, string $text, string $action, string $question, string $ending, ?int $since = null, ?int $until = null, ?string $detectionId = null): array {
		$refusal = $this->refusal($uid, $kind, $actor);
		return [
			'kind' => $kind,
			'text' => $text,
			'action' => $action,
			'question' => $question,
			'ending' => $ending,
			'since' => $since,
			'until' => $until,
			'detectionId' => $detectionId,
			'canEnd' => $refusal === null,
			'refusal' => $refusal === null ? null : self::describeRefusal($refusal, $l),
		];
	}
}
