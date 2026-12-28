<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Tests;

use OCA\IntrusionDetection\Login\CurrentSession;
use OCP\ISession;

/**
 * The session a test chooses.
 */
class FixedSession extends CurrentSession {
	public function __construct(
		private readonly ISession $session,
	) {
	}

	#[\Override]
	public function get(): ISession {
		return $this->session;
	}
}
