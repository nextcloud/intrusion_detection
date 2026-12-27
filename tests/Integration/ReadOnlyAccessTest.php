<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Tests\Integration;

use OC\AppFramework\Middleware\Security\Exceptions\NotAdminException;
use OC\AppFramework\Middleware\Security\SecurityMiddleware;
use OC\AppFramework\Utility\ControllerMethodReflector;
use OC\Settings\AuthorizedGroupMapper;
use OCA\IntrusionDetection\Admin\CheckList;
use OCA\IntrusionDetection\Admin\GlobalSettingsPresenter;
use OCA\IntrusionDetection\Admin\StatusService;
use OCA\IntrusionDetection\AdminChange\Approvers;
use OCA\IntrusionDetection\AdminChange\DelegatedGroups;
use OCA\IntrusionDetection\AppInfo\Application;
use OCA\IntrusionDetection\Check\Checks\AdminChange\AdminChange;
use OCA\IntrusionDetection\Confirm\Administrators;
use OCA\IntrusionDetection\Controller\AdminOCSController;
use OCA\IntrusionDetection\Db\DetectionFilter;
use OCA\IntrusionDetection\Net\RemoteAddressResolver;
use OCA\IntrusionDetection\Settings\Admin;
use OCA\IntrusionDetection\Tests\Unit\Controller\RouteTable;
use OCP\App\IAppManager;
use OCP\AppFramework\Services\IInitialState;
use OCP\Group\ISubAdmin;
use OCP\IGroupManager;
use OCP\IL10N;
use OCP\INavigationManager;
use OCP\IRequest;
use OCP\IURLGenerator;
use OCP\IUserSession;
use OCP\Security\Ip\IRemoteAddress;
use OCP\Server;
use OCP\Settings\IManager;
use PHPUnit\Framework\Attributes\Group;
use Psr\Log\LoggerInterface;

/**
 * Read-only access for a group, through core's own delegation of an admin
 * settings page: what core lets its members call, what the page gives
 * them, and that the app still treats joining the group as a grant of
 * administration rights.
 */
#[Group('DB')]
class ReadOnlyAccessTest extends AdminChangeTestCase {
	private const GROUP = 'ids-ac-viewers';

	protected function setUp(): void {
		parent::setUp();
		$this->createGroup(self::GROUP);
		$qb = $this->db->getQueryBuilder();
		$qb->insert('authorized_groups')
			->values(['group_id' => $qb->createNamedParameter(self::GROUP), 'class' => $qb->createNamedParameter(Admin::class)])
			->executeStatement();
		$this->rebuild();
	}

	protected function tearDown(): void {
		Server::get(IUserSession::class)->setUser(null);
		parent::tearDown();
	}

	public function testViewersReachTheMarkedRoutesAndNoOther(): void {
		$this->group(self::GROUP)->addUser($this->user($this->bob));

		$this->assertSame([
			'GET /api/v1/detections',
			'GET /api/v1/detections/{id}',
			'GET /api/v1/lookup',
			'GET /api/v1/stats/daily',
			'POST /api/v1/incidents/report',
			'POST /api/v1/incidents/report/download',
		], $this->reachable($this->bob));
		$this->assertSame([], $this->reachable($this->dave), 'An ordinary account');
		$this->assertCount(count($this->adminRoutes()), $this->reachable($this->alice), 'An administrator');
	}

	public function testCoreOffersThePageForDelegationAndShowsItToTheGroup(): void {
		$this->group(self::GROUP)->addUser($this->user($this->bob));
		$manager = Server::get(IManager::class);

		$offered = $manager->getAdminDelegatedSettings()[Application::APP_ID]['settings'];
		$this->assertSame([Admin::class], array_map(get_class(...), $offered));
		$this->assertStringContainsString('read-only', (string)$offered[0]->getName());
		$this->assertSame([], $offered[0]->getAuthorizedAppConfig(), 'Viewers write no setting through core either');

		$allowed = array_merge(...$manager->getAllowedAdminSettings(Application::APP_ID, $this->user($this->bob)));
		$this->assertSame([Admin::class], array_map(get_class(...), $allowed));
		$this->assertSame([], $manager->getAllowedAdminSettings(Application::APP_ID, $this->user($this->dave)));
	}

	public function testThePageTellsViewersNothingAboutTheSetup(): void {
		$this->group(self::GROUP)->addUser($this->user($this->bob));

		$state = $this->pageState($this->bob);
		$this->assertTrue($state['readOnly']);
		$this->assertSame(['readOnly', 'status', 'severities', 'docUrl'], array_keys($state));
		$this->assertSame(['state', 'learning', 'last24h', 'activeBans'], array_keys($state['status']));

		$state = $this->pageState($this->alice);
		$this->assertFalse($state['readOnly']);
		$this->assertArrayHasKey('settings', $state);
	}

	public function testViewersFollowTheRulesOfAdministratorsAndApproveNothing(): void {
		$this->group(self::GROUP)->addUser($this->user($this->bob));

		$this->assertFalse(Server::get(Approvers::class)->isApprover($this->bob));
		$administrators = new Administrators(Server::get(IGroupManager::class), new DelegatedGroups(Server::get(AuthorizedGroupMapper::class), Server::get(LoggerInterface::class)));
		$this->assertTrue($administrators->isAdministrator($this->user($this->bob)));
	}

	public function testJoiningTheGroupIsReportedAndCanNeedApproval(): void {
		$this->addAsWeb(self::GROUP, $this->bob);
		$this->assertTrue($this->inGroup(self::GROUP, $this->bob));
		$granted = $this->detections->findList(new DetectionFilter(checkIds: [AdminChange::ID], limit: 5));
		$this->assertCount(1, $granted);
		$this->assertSame([DelegatedGroups::VIEWER_NAME], $this->facts($granted[0])['delegated']);

		$this->requireApproval();
		$this->addAsWeb(self::GROUP, $this->dave);
		$this->assertFalse($this->inGroup(self::GROUP, $this->dave), 'Waits for a second administrator');
	}

	public function testTheNameOfTheDelegationIsKeptInStep(): void {
		$this->assertSame(Admin::class, DelegatedGroups::VIEWER_CLASS);
	}

	/**
	 * @return array<string, mixed>
	 */
	private function pageState(string $uid): array {
		Server::get(IUserSession::class)->setUser($this->user($uid));
		$state = $this->createMock(IInitialState::class);
		$provided = [];
		$state->method('provideInitialState')->willReturnCallback(static function (string $key, mixed $data) use (&$provided): void {
			$provided[$key] = $data;
		});
		$container = (new Application())->getContainer();
		$page = new Admin(
			$container->get(StatusService::class),
			$container->get(CheckList::class),
			$container->get(GlobalSettingsPresenter::class),
			$container->get(RemoteAddressResolver::class),
			$state,
			Server::get(IURLGenerator::class),
			$container->get(IL10N::class),
			$this->settingsEditor(),
			Server::get(IUserSession::class),
			Server::get(IGroupManager::class),
		);
		$page->getForm();
		return $provided['admin'];
	}

	/**
	 * Every route of the admin API, by its key.
	 *
	 * @return array<string, \ReflectionMethod>
	 */
	private function adminRoutes(): array {
		$routes = [];
		foreach (RouteTable::controllers() as $class) {
			if (is_subclass_of($class, AdminOCSController::class)) {
				foreach (RouteTable::methods($class) as $method) {
					$routes[RouteTable::key($method)] = $method;
				}
			}
		}
		ksort($routes);
		return $routes;
	}

	/**
	 * The admin routes core's own security check lets an account call.
	 *
	 * @return list<string>
	 */
	private function reachable(string $uid): array {
		Server::get(IUserSession::class)->setUser($this->user($uid));
		$request = $this->createMock(IRequest::class);
		$request->method('passesStrictCookieCheck')->willReturn(true);
		$request->method('passesCSRFCheck')->willReturn(true);
		$container = (new Application())->getContainer();
		$reached = [];
		foreach ($this->adminRoutes() as $key => $method) {
			$controller = $container->get($method->getDeclaringClass()->getName());
			$reflector = Server::get(ControllerMethodReflector::class);
			$reflector->reflect($controller, $method->getName());
			$middleware = new SecurityMiddleware(
				$request,
				$reflector,
				$this->createMock(INavigationManager::class),
				Server::get(IURLGenerator::class),
				Server::get(LoggerInterface::class),
				Application::APP_ID,
				true,
				Server::get(IGroupManager::class),
				Server::get(ISubAdmin::class),
				Server::get(IAppManager::class),
				$container->get(IL10N::class),
				Server::get(AuthorizedGroupMapper::class),
				Server::get(IUserSession::class),
				Server::get(IRemoteAddress::class),
			);
			try {
				$middleware->beforeController($controller, $method->getName());
				$reached[] = $key;
			} catch (NotAdminException) {
				// Closed for this account.
			}
		}
		return $reached;
	}
}
