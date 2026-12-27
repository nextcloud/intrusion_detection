<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Privacy;

use OCA\IntrusionDetection\AppInfo\Application;
use OCA\IntrusionDetection\Export\FirewallExporter;
use OCP\BackgroundJob\IJob;
use OCP\BackgroundJob\IJobList;
use OCP\Config\IUserConfig;
use OCP\IAppConfig;
use OCP\IDBConnection;
use OCP\Migration\Attributes\CreateTable;
use OCP\Notification\IManager as INotificationManager;

/**
 * Deletes everything the app stored on this server, for
 * {@see \OCA\IntrusionDetection\Repair\RemoveData}.
 *
 * What stays: the settings in config.php, which an administrator wrote
 * there, and the notification that tells the administrators that the app
 * was switched off, which belongs to Nextcloud's notifications app.
 *
 * A removal that failed halfway can be repeated. The record of the
 * migrations goes before the tables, and the app's version last: whenever
 * it stopped, enabling the app again creates the tables that are missing.
 */
class AppDataRemoval {
	public function __construct(
		private readonly IDBConnection $db,
		private readonly IJobList $jobList,
		private readonly INotificationManager $notifications,
		private readonly IUserConfig $userConfig,
		private readonly IAppConfig $appConfig,
		private readonly FirewallExporter $exporter,
	) {
	}

	public function removeAll(): void {
		foreach (self::jobs() as $job) {
			$this->jobList->remove($job);
		}
		$this->exporter->clear();
		$this->notifications->markProcessed($this->notifications->createNotification()->setApp(Application::APP_ID));
		$this->userConfig->deleteApp(Application::APP_ID);
		// Core only creates the tables of migrations it has no record of.
		$qb = $this->db->getQueryBuilder();
		$qb->delete('migrations')
			->where($qb->expr()->eq('app', $qb->createNamedParameter(Application::APP_ID)))
			->executeStatement();
		foreach (self::tables() as $table) {
			$this->db->dropTable($table);
		}
		$this->appConfig->deleteApp(Application::APP_ID);
	}

	/**
	 * The tables the app's migrations say they create. Only these are
	 * dropped, never every table with a name like them.
	 *
	 * @return list<string>
	 */
	public static function tables(): array {
		$tables = [];
		foreach (self::classesIn('Migration') as $class) {
			foreach ((new \ReflectionClass($class))->getAttributes(CreateTable::class) as $attribute) {
				$tables[] = $attribute->newInstance()->getTable();
			}
		}
		return $tables;
	}

	/**
	 * @return list<class-string<IJob>>
	 */
	public static function jobs(): array {
		return array_values(array_filter(self::classesIn('BackgroundJob'), static fn (string $class): bool => is_subclass_of($class, IJob::class)));
	}

	/**
	 * @return list<class-string>
	 */
	private static function classesIn(string $folder): array {
		$classes = [];
		foreach (glob(dirname(__DIR__) . '/' . $folder . '/*.php') ?: [] as $file) {
			/** @var class-string $class */
			$class = 'OCA\\IntrusionDetection\\' . $folder . '\\' . basename($file, '.php');
			$classes[] = $class;
		}
		return $classes;
	}
}
