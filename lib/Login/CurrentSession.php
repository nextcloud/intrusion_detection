<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Login;

use OCP\ISession;
use Psr\Container\ContainerInterface;

/**
 * The session of the request, looked up each time it is used.
 *
 * A request guard runs before core starts the session, and the services it
 * builds live as long as the request. A service that has the session
 * injected would keep the empty one from before the start, so services take
 * this class instead (ArchitectureTest checks it).
 */
class CurrentSession {
	public function __construct(
		private readonly ContainerInterface $container,
	) {
	}

	public function get(): ISession {
		return $this->container->get(ISession::class);
	}
}
