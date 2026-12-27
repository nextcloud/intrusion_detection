<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Repair;

use OCA\IntrusionDetection\AppInfo\Application;
use OCA\IntrusionDetection\Privacy\AppDataRemoval;
use OCP\App\Events\AppDisableEvent;
use OCP\EventDispatcher\IEventDispatcher;
use OCP\Migration\IOutput;
use OCP\Migration\IRepairStep;

/**
 * Deletes the app's data when the app is removed from the server.
 *
 * Core runs the uninstall steps of an app whenever it is disabled: by the
 * Disable button, `occ app:disable`, or a server upgrade the app is not
 * ready for. Nothing tells a step whether the app is removed as well, and a
 * disabled app must find its data again. So this step looks at who disables
 * the app, and acts only for the two callers in core that remove its files
 * next. `occ app:remove --keep-data` runs no uninstall step at all. Should
 * core rename these callers, the data stays, which is the safe mistake.
 *
 * The app store's Remove button is only offered for a disabled app, and
 * core runs no step then: the data stays, as the README says.
 *
 * The data goes after the other listeners of the event have run: the app
 * still tells the administrators that it was switched off, and needs its
 * tables and settings for that. An error there reaches the caller, which
 * then keeps the app's files, so that the removal can be repeated.
 */
class RemoveData implements IRepairStep {
	/** Callers that remove the app: class and method */
	private const REMOVALS = [
		'OC\\Core\\Command\\App\\Remove::execute',
		'OCA\\Appstore\\Controller\\ApiController::uninstallApp',
	];

	public function __construct(
		private readonly IEventDispatcher $events,
		private readonly AppDataRemoval $data,
	) {
	}

	#[\Override]
	public function getName(): string {
		return 'Delete the data of intrusion detection if the app is removed';
	}

	#[\Override]
	public function run(IOutput $output): void {
		if (!self::isRemoval()) {
			return;
		}
		$this->events->addListener(AppDisableEvent::class, function (AppDisableEvent $event): void {
			if ($event->getAppId() === Application::APP_ID) {
				$this->data->removeAll();
			}
		}, PHP_INT_MIN);
	}

	private static function isRemoval(): bool {
		foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS) as $frame) {
			if (in_array(($frame['class'] ?? '') . '::' . $frame['function'], self::REMOVALS, true)) {
				return true;
			}
		}
		return false;
	}
}
