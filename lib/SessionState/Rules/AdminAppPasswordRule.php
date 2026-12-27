<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\SessionState\Rules;

use OCA\IntrusionDetection\Confirm\AdminAppPasswords;
use OCA\IntrusionDetection\Login\CoreSession;
use OCA\IntrusionDetection\Login\SessionMarkers;
use OCA\IntrusionDetection\Net\RemoteAddressResolver;
use OCA\IntrusionDetection\SessionState\ISessionStateRule;
use OCA\IntrusionDetection\SessionState\RequestTarget;
use OCA\IntrusionDetection\SessionState\SessionBlock;
use OCP\IRequest;
use OCP\IUserSession;

/**
 * "Administrators use app passwords from known networks only"
 * ({@see AdminAppPasswords}) for every request logged in with an app
 * password or Bearer token, also when the app reuses its session. The
 * request is refused like an app that cannot confirm its login; the app
 * password and the session stay, as the network decides about each request.
 */
class AdminAppPasswordRule implements ISessionStateRule {
	public const ERROR = 'admin_app_password_network';
	public const MESSAGE = 'App passwords of administrators work from known networks only. Log in with a browser and answer the question about this app in your security settings.';

	public function __construct(
		private readonly AdminAppPasswords $appPasswords,
		private readonly CoreSession $coreSession,
		private readonly RemoteAddressResolver $addresses,
		private readonly IUserSession $userSession,
		private readonly IRequest $request,
	) {
	}

	#[\Override]
	public function check(SessionMarkers $state, RequestTarget $target): ?SessionBlock {
		if ($this->coreSession->appPassword() === null) {
			return null;
		}
		$user = $this->userSession->getUser();
		$source = $this->addresses->current();
		if ($user === null || !$this->appPasswords->refuses($user, $source)) {
			return null;
		}
		$this->appPasswords->recordRefusal($user, $source, $this->coreSession->loginTokenId(), $this->request->getHeader('User-Agent'));
		return new SessionBlock(self::ERROR, StepUpRule::DAV_HEADER, self::MESSAGE);
	}
}
