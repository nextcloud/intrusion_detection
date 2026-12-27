<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Admin;

use OCA\IntrusionDetection\Audit\AuditLogger;
use OCA\IntrusionDetection\Db\Detection;
use OCA\IntrusionDetection\Db\DetectionMapper;
use OCP\AppFramework\Db\DoesNotExistException;
use OCP\AppFramework\Utility\ITimeFactory;

/**
 * What administrators decided about detections: reviewed, or a false alarm,
 * with an optional note. Only a record for the administrators: it lifts no
 * block and changes nothing about how later attacks are handled.
 */
class DetectionReviews {
	public const MAX_NOTE = 255;

	public function __construct(
		private readonly DetectionMapper $detections,
		private readonly ITimeFactory $timeFactory,
		private readonly AuditLogger $audit,
	) {
	}

	/**
	 * Record a decision, replace an earlier one, or open the detection again
	 * with `null`.
	 *
	 * @param Detection::REVIEW_*|null $review
	 * @throws DoesNotExistException
	 */
	public function decide(string $id, ?string $review, string $note, string $actor): Detection {
		$detection = $this->detections->findById($id);
		$note = $review === null ? '' : mb_substr(trim($note), 0, self::MAX_NOTE);
		$detection->setReview($review);
		$detection->setReviewNote($note === '' ? null : $note);
		$detection->setReviewedBy($review === null ? null : $actor);
		$detection->setReviewedAt($review === null ? null : $this->timeFactory->getTime());
		$this->detections->update($detection);
		$parameters = ['id' => $id, 'check' => $detection->getCheckId(), 'actor' => $actor, 'note' => $note];
		$this->audit->log(match ($review) {
			Detection::REVIEW_REVIEWED => 'detection %s (%s) marked as reviewed by %s: %s',
			Detection::REVIEW_FALSE_ALARM => 'detection %s (%s) marked as a false alarm by %s: %s',
			default => 'detection %s (%s) opened again by %s%s',
		}, $parameters);
		return $detection;
	}
}
