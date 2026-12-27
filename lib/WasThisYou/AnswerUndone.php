<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\WasThisYou;

use OCA\IntrusionDetection\Db\Detection;

/**
 * What taking back "No, it was not me" did ({@see AnswerUndo}).
 */
final readonly class AnswerUndone {
	/**
	 * @param Detection $detection the detection, which asks again
	 * @param list<string> $restored what was undone, in sentences for the user
	 * @param list<string> $kept what was not or cannot be undone, in sentences for the user
	 */
	public function __construct(
		public Detection $detection,
		public array $restored,
		public array $kept,
	) {
	}
}
