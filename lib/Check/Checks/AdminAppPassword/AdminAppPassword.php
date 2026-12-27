<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Check\Checks\AdminAppPassword;

use OCA\IntrusionDetection\Check\ICheck;
use OCA\IntrusionDetection\Db\Detection;
use OCA\IntrusionDetection\Definition\Category;
use OCA\IntrusionDetection\Definition\CheckDefinition;
use OCA\IntrusionDetection\Definition\CheckTexts;
use OCA\IntrusionDetection\Definition\CostClass;
use OCA\IntrusionDetection\Definition\DataKind;
use OCA\IntrusionDetection\Definition\Mode;
use OCA\IntrusionDetection\Definition\ResponseType;
use OCA\IntrusionDetection\Definition\Severity;
use OCA\IntrusionDetection\Explain\AdminAdvice;
use OCA\IntrusionDetection\Explain\DateFormatter;
use OCA\IntrusionDetection\Explain\DetectionFacts;
use OCA\IntrusionDetection\Explain\IAdvisesAdmin;
use OCA\IntrusionDetection\Explain\IAsksWasThisYou;
use OCA\IntrusionDetection\Explain\IExplainsDetection;
use OCA\IntrusionDetection\Explain\IExplainsToUser;
use OCA\IntrusionDetection\Explain\UserNotice;
use OCP\IL10N;

/**
 * An app password of an administrator was used from outside the known
 * networks while that is refused
 * ({@see \OCA\IntrusionDetection\Confirm\AdminAppPasswords}). One detection
 * per account and network while the app keeps trying; the administrator is
 * told at most once an hour. "Yes, it was me" allows the network, "No, it
 * was not me" revokes the app password.
 */
final class AdminAppPassword implements ICheck, IAdvisesAdmin, IExplainsDetection, IExplainsToUser, IAsksWasThisYou {
	public const ID = 'admin_app_password';

	public function __construct(
		private readonly DateFormatter $dates,
	) {
	}

	#[\Override]
	public function definition(): CheckDefinition {
		return new CheckDefinition(
			id: self::ID,
			category: Category::Internal,
			defaultMode: Mode::Protect,
			severity: Severity::Medium,
			params: [],
			responses: [ResponseType::NotifyAdmin, ResponseType::NotifyUser],
			defaultResponses: [ResponseType::NotifyUser],
			cost: CostClass::OnLoginOnly,
			stores: [DataKind::Detections],
			texts: static fn (IL10N $l): CheckTexts => new CheckTexts(
				name: $l->t('App password of an administrator refused'),
				shortName: $l->t('Admin app password'),
				summary: $l->t('An app password of an administrator was used from outside the known networks.'),
				detects: $l->t('App passwords need no second factor and no extra confirmation, so a copied one works from anywhere. While "Administrators use app passwords from known networks only" is on, an app password of an administrator is refused outside the trusted networks and the networks the administrator allowed for their own account.'),
				decides: $l->t('Records the refused requests of one administrator from one network. The administrator is told at most once an hour.'),
				wrong: $l->t('An app of the administrator on a new network, for example a phone on the road. The administrator answers "Yes, it was me", and apps work from there for 30 days.'),
				data: $l->t('Detections: the account, the address and the ids of the app passwords, never the app passwords themselves.'),
			),
			internal: true,
			adminAlerts: CheckDefinition::VICTIM_ALERTS,
		);
	}

	#[\Override]
	public function asksWasThisYou(Detection $detection): bool {
		return true;
	}

	#[\Override]
	public function narrative(Detection $detection, IL10N $l): array {
		$stored = DetectionFacts::of($detection);
		$ip = $detection->getIp();
		return [
			$ip === null
				? $l->t('At %1$s an app password of the administrator %2$s was used from an unknown address.', [$this->dates->dateTime($stored->first), (string)$detection->getUid()])
				: $l->t('At %1$s an app password of the administrator %2$s was used from %3$s.', [$this->dates->dateTime($stored->first), (string)$detection->getUid(), $ip]),
			$l->t('App passwords of administrators work from known networks only, and this is none, so the request was refused. The app password itself was kept.'),
		];
	}

	#[\Override]
	public function adminAdvice(Detection $detection, IL10N $l): string {
		return $l->t('Ask %s, for example by phone, whether one of their apps was used there. If not, someone has a copy of an app password: it must be revoked.', [AdminAdvice::account($detection, $l)]);
	}

	#[\Override]
	public function userNotice(Detection $detection, IL10N $l): UserNotice {
		return new UserNotice(
			$l->t('An app was refused outside your known networks'),
			[
				$l->t('An app password of your account was used from a network that is not known. You are an administrator, and app passwords of administrators work from known networks only, so the app was refused.'),
			],
			[
				$l->t('If this was one of your apps, answer "Yes, it was me". Your apps then work from this network for 30 days. To allow a network for good, add it to the trusted networks in the settings of Intrusion detection.'),
				$l->t('If it was not you, someone has one of your app passwords. Answer "No, it was not me": the app password is then revoked.'),
			],
		);
	}
}
