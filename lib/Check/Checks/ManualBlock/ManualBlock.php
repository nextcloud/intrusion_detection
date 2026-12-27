<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Check\Checks\ManualBlock;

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
use OCA\IntrusionDetection\Explain\IAdvisesAdmin;
use OCP\IL10N;

/**
 * Blocks an administrator added by hand (admin page or occ).
 */
final class ManualBlock implements ICheck, IAdvisesAdmin {
	public const ID = 'manual';

	#[\Override]
	public function definition(): CheckDefinition {
		return new CheckDefinition(
			id: self::ID,
			category: Category::Internal,
			defaultMode: Mode::Protect,
			severity: Severity::Medium,
			params: [],
			responses: [ResponseType::Ban],
			defaultResponses: [ResponseType::Ban],
			cost: CostClass::Background,
			stores: [DataKind::Bans],
			texts: static fn (IL10N $l): CheckTexts => new CheckTexts(
				name: $l->t('Blocked by an administrator'),
				shortName: $l->t('Blocked by an admin'),
				summary: $l->t('An administrator blocked this address by hand.'),
				detects: $l->t('Nothing: an administrator added the block on the admin page or with occ.'),
				decides: $l->t('The block lasts as long as the administrator chose.'),
				wrong: $l->t('Lift the block on the Blocks tab or with occ intrusion:bans:lift.'),
				data: $l->t('The blocked address or network, who blocked it, the note, and when it expires.'),
			),
			internal: true,
		);
	}

	#[\Override]
	public function adminAdvice(Detection $detection, IL10N $l): string {
		return AdminAdvice::address($detection, $l);
	}
}
