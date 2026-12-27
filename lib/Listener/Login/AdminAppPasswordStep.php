<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Listener\Login;

use OCA\IntrusionDetection\Confirm\AdminAppPasswords;
use OCA\IntrusionDetection\Login\LoginKind;

/**
 * Notes that a login with an app password is refused for its network
 * ({@see AdminAppPasswords}), so that the login history does not count it
 * as a login that went through. The request itself is refused by the
 * session rule ({@see \OCA\IntrusionDetection\SessionState\Rules\AdminAppPasswordRule}),
 * or by the login listener where no rule runs.
 */
class AdminAppPasswordStep implements ILoginStep {
	public function __construct(
		private readonly AdminAppPasswords $appPasswords,
	) {
	}

	#[\Override]
	public static function appliesTo(LoginFacts $facts): bool {
		return $facts->adminAppPasswordNetworksOnly && ($facts->kind === LoginKind::AppPasswordBasic || $facts->kind === LoginKind::Bearer);
	}

	#[\Override]
	public function handle(LoginFacts $facts): void {
		$facts->appPasswordRefused = $this->appPasswords->refuses($facts->user, $facts->source);
	}
}
