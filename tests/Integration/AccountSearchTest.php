<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Tests\Integration;

use OCA\IntrusionDetection\Admin\StatusService;
use OCA\IntrusionDetection\AppInfo\Application;
use OCA\IntrusionDetection\Check\Checks\AccountUnderAttack\AccountUnderAttack;
use OCA\IntrusionDetection\Check\Checks\AdminChange\AdminChange;
use OCA\IntrusionDetection\Check\Checks\CredentialStuffing\CredentialStuffing;
use OCA\IntrusionDetection\Config\ModeState;
use OCA\IntrusionDetection\Controller\DetectionApiController;
use OCA\IntrusionDetection\Db\Detection;
use OCA\IntrusionDetection\Db\DetectionFilter;
use OCA\IntrusionDetection\Db\DetectionMapper;
use OCA\IntrusionDetection\Definition\Mode;
use OCA\IntrusionDetection\Detection\DetectionDraft;
use OCA\IntrusionDetection\Detection\DetectionService;
use OCA\IntrusionDetection\Net\SourceKey;
use OCP\IUserManager;
use OCP\IUserSession;
use OCP\L10N\IFactory;
use OCP\Server;
use PHPUnit\Framework\Attributes\Group;

/**
 * Searching an account on the admin page finds the detections about it and
 * those that name it among several, each once; the account's own pages
 * still list only its own.
 */
#[Group('DB')]
class AccountSearchTest extends IntegrationTestCase {
	private DetectionMapper $mapper;
	private DetectionApiController $controller;

	protected function setUp(): void {
		parent::setUp();
		$this->mapper = Server::get(DetectionMapper::class);
		$userManager = Server::get(IUserManager::class);
		foreach (['ids_admin', 'ids_alice'] as $uid) {
			if (!$userManager->userExists($uid)) {
				$userManager->createUser($uid, 'Ids-Test-Password-2026');
			}
		}
		Server::get(IUserSession::class)->setUser($userManager->get('ids_admin'));
		$this->controller = (new Application())->getContainer()->get(DetectionApiController::class);
	}

	protected function tearDown(): void {
		Server::get(IUserSession::class)->setUser(null);
		foreach (['ids_admin', 'ids_alice'] as $uid) {
			Server::get(IUserManager::class)->get($uid)?->delete();
		}
		parent::tearDown();
	}

	public function testTheFilterFindsEveryDetectionOfAnAccountOnceAndPages(): void {
		$expected = [
			$this->attack('203.0.113.1', ['ids_alice', 'bob', 'carol'], 500),
			// Its own account and a target at the same time: two reasons, one row.
			$this->record(new DetectionDraft(AccountUnderAttack::ID, null, 'ids_alice', self::factsOf(AccountUnderAttack::ID, ['targets' => ['ids_alice']])), 400),
			$this->record(new DetectionDraft(AdminChange::ID, null, 'bob', self::factsOf(AdminChange::ID, ['actor' => 'ids_alice', 'kind' => 'admin_granted'])), 300),
			$this->withoutAccountRow('ids_alice', 200),
			$this->attack('203.0.113.2', ['bob', 'ids_alice'], 100),
		];
		$this->attack('203.0.113.3', ['bob', 'carol'], 50);

		$this->assertSame(array_reverse($expected), self::ids($this->mapper->findList(new DetectionFilter(account: 'ids_alice'))), 'newest first, each once');
		$this->assertSame(5, $this->mapper->count(new DetectionFilter(account: 'ids_alice')));
		$this->assertSame([$expected[4], $expected[0]], self::ids($this->mapper->findList(new DetectionFilter(checkIds: [CredentialStuffing::ID], account: 'ids_alice'))), 'together with other filters');
		$this->assertSame(0, $this->mapper->count(new DetectionFilter(account: 'nobody')));

		$paged = [];
		for ($offset = 0; $offset < 6; $offset += 2) {
			$page = $this->controller->detections(user: 'ids_alice', limit: 2, offset: $offset)->getData();
			$this->assertSame($offset < 4, $page['hasMore']);
			array_push($paged, ...array_column($page['detections'], 'id'));
		}
		$this->assertSame(array_reverse($expected), $paged);
	}

	public function testTheAccountsOwnPagesListOnlyItsOwnDetections(): void {
		$this->attack('203.0.113.1', ['ids_alice', 'bob'], 200);
		$own = $this->withoutAccountRow('ids_alice', 100);
		$this->assertSame([$own], self::ids($this->mapper->findList(new DetectionFilter(uid: 'ids_alice'))));
	}

	public function testTheLookupSaysThatTheAccountWasOneOfSeveral(): void {
		$attack = $this->attack('203.0.113.1', ['ids_alice', 'bob', 'carol'], 100);
		$result = $this->controller->lookup('ids_alice')->getData();
		$this->assertSame('user', $result['kind']);
		$this->assertSame([$attack], array_column($result['detections'], 'id'));
		$this->assertSame(3, $result['detections'][0]['accounts']);
		$this->assertNull($result['detections'][0]['uid']);
	}

	public function testTheBannerCountsTheAccountsAnAttackNames(): void {
		$this->attack('203.0.113.1', ['ids_alice', 'bob', 'carol'], 100);
		$this->withoutAccountRow('dave', 100);
		$this->record(new DetectionDraft(AdminChange::ID, null, 'bob', self::factsOf(AdminChange::ID, ['actor' => 'some-admin', 'kind' => 'admin_granted'])), 100);
		$status = Server::get(StatusService::class)->status(Server::get(IFactory::class)->get(Application::APP_ID, 'en'));
		$this->assertSame(4, $status['last24h']['accounts'], 'alice, bob, carol and dave; not who made the change');
	}

	/**
	 * @param list<string> $targets
	 */
	private function attack(string $ip, array $targets, int $ago): string {
		return $this->record(new DetectionDraft(CredentialStuffing::ID, SourceKey::fromIp($ip), null, self::factsOf(CredentialStuffing::ID, ['targets' => $targets])), $ago);
	}

	private function record(DetectionDraft $draft, int $ago): string {
		[$detection] = Server::get(DetectionService::class)->record($draft, new ModeState(Mode::Protect, Mode::Protect));
		$detection->setCreatedTime(time() - $ago);
		return (string)$this->mapper->update($detection)->getId();
	}

	/**
	 * A detection stored without the accounts recorded for it.
	 */
	private function withoutAccountRow(string $uid, int $ago): string {
		$detection = new Detection();
		$detection->setCheckId(AccountUnderAttack::ID);
		$detection->setSeverity('high');
		$detection->setEnforced(true);
		$detection->setUid($uid);
		$detection->setExplanationData([]);
		$detection->setActionList([]);
		$detection->setCreatedTime(time() - $ago);
		$detection->setLastSeenAt(time() - $ago);
		$detection->setHits(1);
		return (string)$this->mapper->insert($detection)->getId();
	}

	/**
	 * @param list<Detection> $detections
	 * @return list<string>
	 */
	private static function ids(array $detections): array {
		return array_map(static fn (Detection $d): string => (string)$d->getId(), $detections);
	}
}
