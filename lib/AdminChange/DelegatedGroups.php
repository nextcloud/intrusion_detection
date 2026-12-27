<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\AdminChange;

use OC\Settings\AuthorizedGroupMapper;
use Psr\Log\LoggerInterface;

/**
 * Groups that administrators gave parts of the administration settings to
 * (Administration settings → Administration privileges). The settings app
 * stores each delegation as a row of group id and settings class in
 * `authorized_groups`; joining such a group grants administration rights.
 *
 * That includes a group with read-only access to this app. Its members can
 * change and approve nothing ({@see Approvers}), but they see the logins,
 * addresses and incidents of every account, so joining it is reported and
 * can need a second administrator, and the login rules for administrators
 * apply to them.
 */
class DelegatedGroups {
	/** The settings class of this app's page; delegating it gives read-only access */
	public const VIEWER_CLASS = 'OCA\IntrusionDetection\Settings\Admin';
	/** How detections name that access: the class name alone, "Admin", would read as full rights */
	public const VIEWER_NAME = 'Intrusion detection (read-only)';

	/** @var array<string, list<string>>|null */
	private ?array $delegations = null;

	public function __construct(
		private readonly AuthorizedGroupMapper $mapper,
		private readonly LoggerInterface $logger,
	) {
	}

	/**
	 * @return array<string, list<string>> group id => short names of the delegated settings classes, sorted
	 */
	public function all(): array {
		if ($this->delegations === null) {
			$delegations = [];
			try {
				foreach ($this->mapper->findAll() as $row) {
					$class = $row->getClass();
					$delegations[$row->getGroupId()][] = $class === self::VIEWER_CLASS ? self::VIEWER_NAME : substr($class, (int)strrpos('\\' . $class, '\\'));
				}
			} catch (\Throwable $e) {
				$this->logger->error('Intrusion detection could not read the delegated administration settings', ['exception' => $e]);
			}
			foreach ($delegations as $gid => $classes) {
				$classes = array_values(array_unique($classes));
				sort($classes);
				$delegations[$gid] = $classes;
			}
			ksort($delegations);
			$this->delegations = $delegations;
		}
		return $this->delegations;
	}

	/**
	 * @return ?list<string> the delegated settings of a group, or null when it has none
	 */
	public function of(string $gid): ?array {
		return $this->all()[$gid] ?? null;
	}
}
