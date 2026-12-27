<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Tests\Integration;

use OC\App\AppManager;
use OC\Core\Command\App\Disable;
use OC\Core\Command\App\Remove;
use OC\Installer;
use OCA\Appstore\Controller\ApiController;
use OCA\IntrusionDetection\AppInfo\Application;
use OCA\IntrusionDetection\Config\UserKeys;
use OCA\IntrusionDetection\Export\FirewallExporter;
use OCA\IntrusionDetection\Privacy\AppDataRemoval;
use OCA\IntrusionDetection\Repair\RemoveData;
use OCA\IntrusionDetection\State\AppState;
use OCP\App\Events\AppDisableEvent;
use OCP\App\IAppManager;
use OCP\BackgroundJob\IJobList;
use OCP\Config\IUserConfig;
use OCP\EventDispatcher\IEventDispatcher;
use OCP\Migration\IOutput;
use OCP\Notification\IManager as INotificationManager;
use OCP\Notification\INotification;
use OCP\Server;
use PHPUnit\Framework\Attributes\Group;
use Psr\Log\LoggerInterface;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

/**
 * Core runs the uninstall step whenever the app is disabled. The step may
 * delete the app's data only when core's own command or endpoint removes
 * the app, called here for real with an app manager that runs the step as
 * core's does.
 */
#[Group('DB')]
class RemoveDataTest extends IntegrationTestCase {
	private int $removals = 0;

	public function testRemovingTheAppDeletesItsData(): void {
		$this->assertSame(0, $this->execute($this->removeCommand()));
		$this->assertSame(1, $this->removals);
	}

	public function testRemovingTheAppWithKeepDataDeletesNothing(): void {
		$this->assertSame(0, $this->execute($this->removeCommand(), ['--keep-data' => true]));
		$this->assertSame(0, $this->removals);
	}

	public function testDisablingTheAppDeletesNothing(): void {
		$this->assertSame(0, $this->execute(new Disable($this->appManager(IAppManager::class))));
		$this->assertSame(0, $this->removals, 'occ app:disable');

		$this->store()->disableApp(Application::APP_ID);
		$this->assertSame(0, $this->removals, 'the Disable button');

		$this->appManager(IAppManager::class)->disableApp(Application::APP_ID, true);
		$this->assertSame(0, $this->removals, 'a server upgrade the app is not ready for');
	}

	public function testRemovingTheEnabledAppThroughTheStoreDeletesItsData(): void {
		$this->store()->uninstallApp(Application::APP_ID);
		$this->assertSame(1, $this->removals);
	}

	public function testAFailedRemovalKeepsTheFiles(): void {
		$installer = $this->createMock(Installer::class);
		$installer->expects($this->never())->method('removeApp');
		$data = $this->createMock(AppDataRemoval::class);
		$data->method('removeAll')->willThrowException(new \RuntimeException('database gone'));

		$this->assertSame(Command::FAILURE, $this->execute(new Remove($this->appManager(IAppManager::class, $data), $installer, $this->createMock(LoggerInterface::class))));
	}

	public function testEveryTableIsDropped(): void {
		$tables = AppDataRemoval::tables();
		sort($tables);
		$this->assertSame(self::tables(), $tables, 'A migration that creates a table says so with #[CreateTable]');
	}

	public function testEveryJobIsRemoved(): void {
		$info = Server::get(IAppManager::class)->getAppInfo(Application::APP_ID);
		$this->assertSame([], array_diff($info['background-jobs'], AppDataRemoval::jobs()));
		$this->assertCount(11, AppDataRemoval::jobs(), 'and those the app queues itself');
	}

	public function testNothingIsLeftAndTheAppCanBeInstalledAgain(): void {
		$notification = $this->createMock(INotification::class);
		$notification->expects($this->once())->method('setApp')->with(Application::APP_ID)->willReturnSelf();
		$notifications = $this->createMock(INotificationManager::class);
		$notifications->method('createNotification')->willReturn($notification);
		$notifications->expects($this->once())->method('markProcessed')->with($notification);
		$exporter = $this->createMock(FirewallExporter::class);
		$exporter->expects($this->once())->method('clear');
		$userConfig = Server::get(IUserConfig::class);
		$userConfig->setValueArray('ids-remove', Application::APP_ID, UserKeys::UNTRUSTED_SECOND_FACTORS, ['totp' => 1]);
		$jobs = Server::get(IJobList::class);
		$app = Application::APP_ID;

		try {
			(new AppDataRemoval($this->db, $jobs, $notifications, $userConfig, $this->appConfig, $exporter))->removeAll();

			foreach (AppDataRemoval::tables() as $table) {
				$this->assertFalse($this->db->tableExists($table), $table);
			}
			$this->assertSame([], $this->appConfig->getKeys($app));
			foreach (['preferences' => 'appid', 'migrations' => 'app'] as $table => $column) {
				$qb = $this->db->getQueryBuilder();
				$result = $qb->select($qb->func()->count('*'))->from($table)->where($qb->expr()->eq($column, $qb->createNamedParameter($app)))->executeQuery();
				$this->assertSame(0, (int)$result->fetchOne(), $table);
				$result->closeCursor();
			}
			foreach (AppDataRemoval::jobs() as $job) {
				$this->assertFalse($jobs->has($job, null), $job);
			}
		} finally {
			// The same steps as installApp(), which would register the app's listeners a second time in this process.
			$this->assertSame($app, Server::get(Installer::class)->installShippedApp($app));
		}
		foreach (AppDataRemoval::tables() as $table) {
			$this->assertTrue($this->db->tableExists($table), $table);
		}
		$this->assertGreaterThan(0, Server::get(AppState::class)->getInt(AppState::INSTALLED_AT), 'a new installation, which starts learning');
	}

	private function removeCommand(): Remove {
		$installer = $this->createMock(Installer::class);
		$installer->expects($this->once())->method('removeApp')->with(Application::APP_ID)->willReturn(true);
		return new Remove($this->appManager(IAppManager::class), $installer, $this->createMock(LoggerInterface::class));
	}

	/**
	 * @param array<string, mixed> $options
	 */
	private function execute(Command $command, array $options = []): int {
		return (new CommandTester($command))->execute(['app-id' => $command instanceof Disable ? [Application::APP_ID] : Application::APP_ID] + $options);
	}

	private function store(): ApiController {
		$installer = $this->createMock(Installer::class);
		$installer->method('removeApp')->willReturn(true);
		$controller = (new \ReflectionClass(ApiController::class))->newInstanceWithoutConstructor();
		foreach (['appManager' => $this->appManager(AppManager::class), 'installer' => $installer] as $property => $value) {
			(new \ReflectionProperty(ApiController::class, $property))->setValue($controller, $value);
		}
		return $controller;
	}

	/**
	 * An app manager that disables the app as core's does: the step first,
	 * then the event.
	 *
	 * @template T of IAppManager
	 * @param class-string<T> $class
	 * @return T
	 */
	private function appManager(string $class, ?AppDataRemoval $data = null): IAppManager {
		if ($data === null) {
			$data = $this->createMock(AppDataRemoval::class);
			$data->method('removeAll')->willReturnCallback(function (): void {
				$this->removals++;
			});
		}
		$manager = $this->createMock($class);
		$manager->method('cleanAppId')->willReturnArgument(0);
		$manager->method('isEnabledForAnyone')->willReturn(true);
		$manager->method('disableApp')->willReturnCallback(function () use ($data): void {
			$listener = null;
			$events = $this->createMock(IEventDispatcher::class);
			$events->method('addListener')->with(AppDisableEvent::class, $this->anything(), PHP_INT_MIN)
				->willReturnCallback(function (string $event, callable $added) use (&$listener): void {
					$listener = $added;
				});
			(new RemoveData($events, $data))->run($this->createMock(IOutput::class));
			if ($listener !== null) {
				$listener(new AppDisableEvent('another_app'));
				$listener(new AppDisableEvent(Application::APP_ID));
			}
		});
		return $manager;
	}
}
