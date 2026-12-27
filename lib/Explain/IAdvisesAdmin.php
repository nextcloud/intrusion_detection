<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Explain;

use OCA\IntrusionDetection\Db\Detection;
use OCP\IL10N;

/**
 * What an administrator can do about a detection of the check, in one or
 * two short sentences. Every check has one.
 *
 * It depends on what was found and on what was done ({@see AdminAdvice}
 * has the words several checks share). "Nothing to do" is only for an
 * attack that was stopped: never when a login with the right password or
 * another access succeeded, and never when Nextcloud only observed.
 */
interface IAdvisesAdmin {
	/**
	 * @return string plain text (the page and emails escape it)
	 */
	public function adminAdvice(Detection $detection, IL10N $l): string;
}
