<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\SessionState;

use OCA\IntrusionDetection\Login\SessionMarkers;
use OCP\AppFramework\Controller;
use OCP\IRequest;
use OCP\IUserSession;
use Psr\Log\LoggerInterface;

/**
 * Whether a request of a logged-in user may proceed: the one decision the
 * session-state middleware (AppFramework) and the WebDAV plugin ask for.
 * Requests of visitors are not looked at.
 *
 * It never throws. An error lets the request pass, so that a broken check
 * does not lock everybody out, except while the session's login waits for
 * its confirmation or was refused: then the request is blocked
 * ({@see SessionStateRules::onError()}), so that an error never lets an
 * unconfirmed login through.
 */
class SessionGate {
	public function __construct(
		private readonly SessionStateRules $rules,
		private readonly SessionMarkers $markers,
		private readonly IUserSession $userSession,
		private readonly IRequest $request,
		private readonly LoggerInterface $logger,
	) {
	}

	/**
	 * @return ?SessionBlock why the request may not proceed, or null to let it pass
	 */
	public function decide(Controller $controller, string $methodName): ?SessionBlock {
		try {
			if (!$this->userSession->isLoggedIn()) {
				return null;
			}
			return $this->rules->check($this->markers, RequestTarget::app($controller, $methodName, $this->request->getMethod(), $this->request->getRequestUri()));
		} catch (\Throwable $e) {
			$this->logger->error('Intrusion detection could not check the session state', ['exception' => $e]);
			return $this->rules->onError($this->markers);
		}
	}

	/**
	 * @return ?SessionBlock why the WebDAV request may not proceed, or null to let it pass
	 */
	public function decideDav(string $method, string $uri): ?SessionBlock {
		try {
			if (!$this->userSession->isLoggedIn()) {
				return null;
			}
			return $this->rules->checkDav($this->markers, $method, $uri);
		} catch (\Throwable $e) {
			$this->logger->error('Intrusion detection could not check the session state of a WebDAV request', ['exception' => $e]);
			return $this->rules->onError($this->markers);
		}
	}

	/**
	 * @return ?SessionBlock why the app password of the session may not be used for the remote.php request, or null
	 */
	public function decideAppPasswordDav(string $method, string $uri): ?SessionBlock {
		try {
			return $this->userSession->isLoggedIn() ? $this->rules->checkAppPassword($this->markers, RequestTarget::dav($method, $uri)) : null;
		} catch (\Throwable $e) {
			$this->logger->error('Intrusion detection could not check the app password of a remote.php request', ['exception' => $e]);
			return null;
		}
	}

	/**
	 * @return ?SessionBlock why the step-up of the session keeps the WebDAV request out, or null
	 */
	public function decideStepUpDav(string $method, string $uri): ?SessionBlock {
		try {
			if (!$this->userSession->isLoggedIn()) {
				return null;
			}
			return $this->rules->checkStepUp($this->markers, RequestTarget::dav($method, $uri));
		} catch (\Throwable $e) {
			$this->logger->error('Intrusion detection could not check the session state of a WebDAV request', ['exception' => $e]);
			return $this->rules->onError($this->markers);
		}
	}
}
