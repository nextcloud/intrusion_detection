<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Tests\Integration;

use OCA\IntrusionDetection\Admin\DetectionPresenter;
use OCA\IntrusionDetection\AppInfo\Application;
use OCA\IntrusionDetection\Check\Checks\ManualBlock\ManualBlock;
use OCA\IntrusionDetection\Check\Checks\SharedAddress\SharedAddress;
use OCA\IntrusionDetection\Config\GlobalSettings;
use OCA\IntrusionDetection\Controller\BanApiController;
use OCA\IntrusionDetection\Controller\CheckApiController;
use OCA\IntrusionDetection\Controller\DetectionApiController;
use OCA\IntrusionDetection\Controller\SettingsApiController;
use OCA\IntrusionDetection\Db\AttemptKind;
use OCA\IntrusionDetection\Db\AttemptMapper;
use OCA\IntrusionDetection\Db\BanMapper;
use OCA\IntrusionDetection\Db\Detection;
use OCA\IntrusionDetection\Db\DetectionMapper;
use OCA\IntrusionDetection\Detection\DetectionTotals;
use OCA\IntrusionDetection\Net\SourceKey;
use OCA\IntrusionDetection\Privacy\UserDataCleanup;
use OCA\IntrusionDetection\Response\BanService;
use OCA\IntrusionDetection\State\AppState;
use OCA\IntrusionDetection\Tests\Unit\Controller\AnswersLikeTheApi;
use OCP\AppFramework\Http;
use OCP\AppFramework\IAppContainer;
use OCP\AppFramework\OCS\OCSNotFoundException;
use OCP\EventDispatcher\IEventDispatcher;
use OCP\IUserManager;
use OCP\IUserSession;
use OCP\Log\Audit\CriticalActionPerformedEvent;
use OCP\Server;
use PHPUnit\Framework\Attributes\Group;

/**
 * The admin API against the real database, through the controller as the
 * page calls it.
 */
#[Group('DB')]
class AdminApiTest extends IntegrationTestCase {
	use AnswersLikeTheApi;

	private const SECRET_FINGERPRINT = '0123456789abcdef0123456789abcdef';
	private const SECRET_NAME_HMAC = 'fedcba9876543210fedcba9876543210';

	private IAppContainer $container;
	private DetectionMapper $detections;
	private BanMapper $bans;
	private BanService $banService;

	protected function setUp(): void {
		parent::setUp();
		$userManager = Server::get(IUserManager::class);
		if (!$userManager->userExists('ids_admin')) {
			$userManager->createUser('ids_admin', 'Ids-Test-Password-2026');
		}
		if (!$userManager->userExists('ids_alice')) {
			$userManager->createUser('ids_alice', 'Ids-Test-Password-2026')?->setDisplayName('Alice Liddell');
		}
		// The acting admin, without setting up a file system.
		Server::get(IUserSession::class)->setUser($userManager->get('ids_admin'));
		$this->container = (new Application())->getContainer();
		$this->detections = Server::get(DetectionMapper::class);
		$this->bans = Server::get(BanMapper::class);
		$this->banService = Server::get(BanService::class);
	}

	protected function tearDown(): void {
		Server::get(IUserSession::class)->setUser(null);
		$userManager = Server::get(IUserManager::class);
		foreach (['ids_admin', 'ids_alice'] as $uid) {
			$userManager->get($uid)?->delete();
		}
		parent::tearDown();
	}

	public function testStatusCountsTheLastDay(): void {
		$this->banService->banManually('203.0.113.7', 1, 'test', null);
		$this->banService->banManually('203.0.113.8', 1, 'test', null);
		$this->insertDetection(SharedAddress::ID, 'high', true, '203.0.113.9', 'ids_alice');
		$this->insertDetection(ManualBlock::ID, 'medium', false, '198.51.100.1', null, actions: [['type' => 'ban', 'enforced' => false]]);
		$this->insertDetection(ManualBlock::ID, 'medium', false, '198.51.100.2', null, actions: [['type' => 'notify_admin', 'enforced' => false]]);
		$this->insertDetection(ManualBlock::ID, 'medium', true, '198.51.100.3', null, createdAt: time() - 3 * 86400);

		$status = $this->container->get(CheckApiController::class)->status()->getData();

		$this->assertSame('protecting', $status['state']);
		$this->assertSame(3, $status['last24h']['detections']);
		$this->assertSame(1, $status['last24h']['enforced']);
		$this->assertSame(2, $status['last24h']['observed']);
		$this->assertSame(2, $status['last24h']['blockedAddresses']);
		$this->assertSame(1, $status['last24h']['wouldHaveBlocked']);
		$this->assertSame(1, $status['last24h']['accounts']);
		$this->assertSame(2, $status['activeBans']);
		$this->assertSame([['id' => 'internal', 'name' => 'Raised by Nextcloud itself', 'enforced' => 1, 'observed' => 2]], $status['last24h']['categories']);
		// The shared-address detection above shows up as a setup problem; the guards are not slow.
		$problems = array_column($status['problems'], 'id');
		$this->assertContains('shared_address', $problems);
		$this->assertNotContains('slow_guards', $problems);
	}

	public function testStatusShowsLearningAndOff(): void {
		$this->appConfig->setValueInt(Application::APP_ID, GlobalSettings::LEARNING_UNTIL, time() + 2 * 86400 + 60);
		$status = $this->container->get(CheckApiController::class)->status()->getData();
		$this->assertSame('learning', $status['state']);
		$this->assertSame(3, $status['learning']['daysLeft']);

		$this->appConfig->setValueBool(Application::APP_ID, GlobalSettings::ENABLED, false);
		$this->assertSame('off', $this->container->get(CheckApiController::class)->status()->getData()['state']);
	}

	public function testChecksListOnlyConfigurableChecks(): void {
		$ids = array_column($this->container->get(CheckApiController::class)->checks()->getData()['checks'], 'id');
		$this->assertNotContains(ManualBlock::ID, $ids);
		$this->assertNotContains(SharedAddress::ID, $ids);
	}

	public function testDetectionsArePagedAndFiltered(): void {
		for ($i = 0; $i < 5; $i++) {
			$this->insertDetection(ManualBlock::ID, 'medium', true, '203.0.113.' . $i, null, createdAt: time() - $i * 60);
		}
		$this->insertDetection(SharedAddress::ID, 'high', false, '198.51.100.7', 'ids_alice', createdAt: time() - 30);

		$queries = $this->db->getInner()->getStats()['executed'];
		$page = $this->container->get(DetectionApiController::class)->detections(limit: 2, offset: 1)->getData();
		$this->assertTrue($page['hasMore']);
		$this->assertCount(2, $page['detections']);
		// Newest first: the shared-address one is second newest.
		$this->assertSame('198.51.100.7', $page['detections'][0]['ip']);
		$this->assertSame(2, $this->db->getInner()->getStats()['executed'] - $queries, 'one query for the page and one for the latest id, no count');
		$last = $this->container->get(DetectionApiController::class)->detections(limit: 2, offset: 4)->getData();
		$this->assertCount(2, $last['detections']);
		$this->assertFalse($last['hasMore']);

		$this->assertCount(1, $this->container->get(DetectionApiController::class)->detections(check: SharedAddress::ID)->getData()['detections']);
		$this->assertCount(1, $this->container->get(DetectionApiController::class)->detections(severity: 'high,critical')->getData()['detections']);
		$this->assertCount(1, $this->container->get(DetectionApiController::class)->detections(mode: 'observed')->getData()['detections']);
		$this->assertCount(5, $this->container->get(DetectionApiController::class)->detections(mode: 'enforced')->getData()['detections']);
		$this->assertCount(1, $this->container->get(DetectionApiController::class)->detections(user: 'ids_alice')->getData()['detections']);
		$this->assertCount(1, $this->container->get(DetectionApiController::class)->detections(address: '203.0.113.3')->getData()['detections']);
		$this->assertCount(3, $this->container->get(DetectionApiController::class)->detections(since: time() - 90)->getData()['detections']);

		$row = $this->container->get(DetectionApiController::class)->detections(check: SharedAddress::ID)->getData()['detections'][0];
		$this->assertSame('Shared address not blocked', $row['checkName']);
		$this->assertSame('internal', $row['category']);
		$this->assertSame('Shared address not blocked from 198.51.100.7. Only observed, as the check is set to Observe.', $row['summary']);
	}

	public function testTheListTellsHowBigADetectionWasAndWhatArrivedSince(): void {
		$controller = $this->container->get(DetectionApiController::class);
		$this->assertSame('0', $controller->detections()->getData()['latest']);

		$this->insertDetection(ManualBlock::ID, 'medium', true, '203.0.113.7', null, facts: ['failures' => 10, 'names' => 6, 'targets' => ['ids_alice']]);
		$named = $this->insertDetection(ManualBlock::ID, 'high', true, '203.0.113.8', null, facts: ['targets' => ['ids_alice', 'ids_bob'], 'sources' => 4]);
		$list = $controller->detections()->getData();
		$this->assertSame($named->getId(), $list['latest']);
		$counts = array_column($list['detections'], 'counts', 'ip');
		$this->assertSame(['failures' => 10, 'accounts' => 6, 'addresses' => null], $counts['203.0.113.7']);
		$this->assertSame(['failures' => null, 'accounts' => 2, 'addresses' => 4], $counts['203.0.113.8']);

		$this->assertSame([], $controller->detections(after: $list['latest'])->getData()['detections']);
		$new = $this->insertDetection(ManualBlock::ID, 'medium', false, '203.0.113.9', null);
		$this->assertSame([$new->getId()], array_column($controller->detections(after: $list['latest'])->getData()['detections'], 'id'));
		$this->assertSame([], $controller->detections(mode: 'enforced', after: $list['latest'])->getData()['detections'], 'the filters apply');
		$this->assertSame(Http::STATUS_BAD_REQUEST, $controller->detections(after: 'x')->getStatus());
	}

	public function testAnAdministratorReviewsDetections(): void {
		$controller = $this->container->get(DetectionApiController::class);
		$alarm = (string)$this->insertDetection(ManualBlock::ID, 'medium', true, '203.0.113.7', null)->getId();
		$seen = (string)$this->insertDetection(ManualBlock::ID, 'medium', true, '203.0.113.8', null)->getId();
		$open = (string)$this->insertDetection(ManualBlock::ID, 'medium', true, '203.0.113.9', null)->getId();
		$ban = $this->banService->banManually('203.0.113.7', 1, 'test', null);
		$audited = [];
		$listener = static function (CriticalActionPerformedEvent $event) use (&$audited): void {
			$audited[] = vsprintf($event->getLogMessage(), array_values($event->getParameters()));
		};
		$dispatcher = Server::get(IEventDispatcher::class);
		$dispatcher->addListener(CriticalActionPerformedEvent::class, $listener);
		try {
			$row = $controller->review($alarm, 'false_alarm', ' our scanner ')->getData();
			$controller->review($seen, 'reviewed');
			$ids = static fn (string $review): array => array_column($controller->detections(review: $review)->getData()['detections'], 'id');
			$this->assertSame(['false_alarm', 'our scanner', 'ids_admin'], [$row['review']['state'], $row['review']['note'], $row['review']['by']]);
			$this->assertEqualsWithDelta(time(), $row['review']['at'], 5);
			$this->assertSame([$alarm], $ids('false_alarm'));
			$this->assertSame([$seen], $ids('reviewed'));
			$this->assertSame([$open], $ids('open'));
			$this->assertCount(3, $ids(''));
			$this->assertTrue($this->bans->findById((string)$ban->getId())->isActive(time()), 'a false alarm lifts no block');

			$this->assertNull($controller->review($seen, 'open')->getData()['review']);
			$this->assertEqualsCanonicalizing([$seen, $open], $ids('open'));
		} finally {
			$dispatcher->removeListener(CriticalActionPerformedEvent::class, $listener);
		}
		$this->assertSame([
			"Intrusion detection: detection $alarm (manual) marked as a false alarm by ids_admin: our scanner",
			"Intrusion detection: detection $seen (manual) marked as reviewed by ids_admin: ",
			"Intrusion detection: detection $seen (manual) opened again by ids_admin",
		], $audited);

		$this->assertSame(Http::STATUS_BAD_REQUEST, $controller->review($open, 'maybe')->getStatus());
		$this->assertSame('note', $controller->review($open, 'reviewed', str_repeat('x', 256))->getData()['param']);
		$this->expectException(OCSNotFoundException::class);
		$controller->review('1', 'reviewed');
	}

	public function testAReviewOutlivesTheAccountThatMadeItWithoutNamingIt(): void {
		$controller = $this->container->get(DetectionApiController::class);
		$id = (string)$this->insertDetection(ManualBlock::ID, 'medium', true, '203.0.113.7', null)->getId();
		$controller->review($id, 'reviewed', 'checked');
		Server::get(UserDataCleanup::class)->deleteUser('ids_admin');
		$review = $controller->detection($id)->getData()['detection']['review'];
		$this->assertSame(['reviewed', 'checked', null], [$review['state'], $review['note'], $review['by']]);
	}

	public function testHitsAddedAfterAReviewKeepIt(): void {
		$controller = $this->container->get(DetectionApiController::class);
		$detection = $this->insertDetection(ManualBlock::ID, 'medium', true, '203.0.113.7', null);
		$controller->review((string)$detection->getId(), 'reviewed');
		$this->detections->updateMerged($detection, 2, time() + 60);
		$row = $controller->detection((string)$detection->getId())->getData()['detection'];
		$this->assertSame(3, $row['hits']);
		$this->assertSame('reviewed', $row['review']['state']);
	}

	public function testDetectionDetailExplainsAndShowsRecentAttemptsWithoutFingerprints(): void {
		$attempts = Server::get(AttemptMapper::class);
		$attempts->insert(AttemptKind::PasswordLogin, '203.0.113.7', '203.0.113.0/24', self::SECRET_NAME_HMAC, 'ids_alice', null, self::SECRET_FINGERPRINT, time() - 120);
		$attempts->insert(AttemptKind::PasswordLogin, '203.0.113.7', '203.0.113.0/24', self::SECRET_NAME_HMAC, null, null, self::SECRET_FINGERPRINT, time() - 60);
		$ban = $this->banService->banManually('203.0.113.7', 1, 'test', null);
		$detection = $this->insertDetection(ManualBlock::ID, 'medium', true, '203.0.113.7', null, facts: [
			'failures' => 14,
			// Checks never store these; the presenter removes them anyway.
			'pw_fp' => self::SECRET_FINGERPRINT,
			'nested' => ['nameHmac' => self::SECRET_NAME_HMAC, 'value' => self::SECRET_FINGERPRINT],
		]);

		$response = $this->container->get(DetectionApiController::class)->detection((string)$detection->getId());
		$detail = $response->getData();
		$json = (string)json_encode($detail);

		$this->assertSame(Http::STATUS_OK, $response->getStatus());
		$this->assertTrue($detail['attemptsAvailable']);
		$this->assertCount(2, $detail['attempts']);
		$this->assertSame(['kind' => 'password_login', 'label' => 'Failed password login', 'uid' => null], array_diff_key($detail['attempts'][0], ['createdAt' => 0]));
		$this->assertSame('ids_alice', $detail['attempts'][1]['uid']);
		$this->assertSame(14, $detail['explanation']['facts']['failures']);
		$this->assertSame([$ban->getId()], array_column($detail['bans'], 'id'));
		$this->assertNotSame('', $detail['text']);
		$this->assertStringStartsWith($detail['detection']['checkName'] . ' from 203.0.113.7. ', $detail['detection']['summary']);
		$this->assertStringNotContainsString(self::SECRET_FINGERPRINT, $json);
		$this->assertStringNotContainsString(self::SECRET_NAME_HMAC, $json);
		$this->assertStringNotContainsString('pw_fp', $json);
	}

	public function testAttemptsAreNotShownForOlderDetections(): void {
		$detection = $this->insertDetection(ManualBlock::ID, 'medium', true, '203.0.113.7', null, createdAt: time() - 7200);
		$detail = $this->container->get(DetectionApiController::class)->detection((string)$detection->getId())->getData();
		$this->assertFalse($detail['attemptsAvailable']);
		$this->assertSame([], $detail['attempts']);
	}

	public function testDetectionListsNeverContainSecrets(): void {
		$this->insertDetection(ManualBlock::ID, 'medium', true, '203.0.113.7', null, facts: ['pw_fp' => self::SECRET_FINGERPRINT]);
		$json = (string)json_encode([
			$this->container->get(DetectionApiController::class)->detections()->getData(),
			$this->container->get(DetectionApiController::class)->lookup('203.0.113.7')->getData(),
			$this->container->get(CheckApiController::class)->status()->getData(),
		]);
		$this->assertStringNotContainsString(self::SECRET_FINGERPRINT, $json);
	}

	public function testLookupByReferenceInAnyForm(): void {
		$detection = $this->insertDetection(ManualBlock::ID, 'medium', true, '203.0.113.7', null);
		$ban = $this->banService->banManually('203.0.113.7', 1, 'test', null);
		$ban->setDetectionId((string)$detection->getId());
		$this->bans->update($ban);
		$reference = $ban->getDisplayReference();

		foreach ([$reference, strtolower($reference), str_replace('-', '', $reference), ' ' . strtolower(str_replace('-', ' ', $reference)) . ' '] as $query) {
			$result = $this->container->get(DetectionApiController::class)->lookup($query)->getData();
			$this->assertSame('reference', $result['kind'], $query);
			$this->assertSame($ban->getId(), $result['bans'][0]['id']);
			$this->assertSame($detection->getId(), $result['detections'][0]['id']);
		}
	}

	public function testLookupByAddressShowsCoveringBlocksAndRecentDetections(): void {
		$this->banService->banManually('203.0.113.0/24', 1, 'test', null);
		$this->insertDetection(ManualBlock::ID, 'medium', true, '203.0.113.7', null);
		$this->insertDetection(ManualBlock::ID, 'medium', true, '203.0.113.7', null, createdAt: time() - 40 * 86400);

		$result = $this->container->get(DetectionApiController::class)->lookup('203.0.113.7')->getData();

		$this->assertSame('address', $result['kind']);
		$this->assertSame(['203.0.113.0/24'], array_column($result['bans'], 'cidr'));
		$this->assertCount(1, $result['detections']);
		$this->assertSame([], $this->container->get(DetectionApiController::class)->lookup('198.51.100.1')->getData()['bans']);
	}

	public function testLookupByUser(): void {
		$this->insertDetection(SharedAddress::ID, 'high', true, null, 'ids_alice');
		$result = $this->container->get(DetectionApiController::class)->lookup('ids_alice')->getData();
		$this->assertSame('user', $result['kind']);
		$this->assertSame(['uid' => 'ids_alice', 'displayName' => 'Alice Liddell'], $result['user']);
		$this->assertCount(1, $result['detections']);

		$this->assertSame('none', $this->container->get(DetectionApiController::class)->lookup('nobody-here')->getData()['kind']);
		$this->assertSame('none', $this->container->get(DetectionApiController::class)->lookup('ZZZZ-ZZZZ')->getData()['kind']);
		$this->assertSame('none', $this->container->get(DetectionApiController::class)->lookup('')->getData()['kind']);
	}

	public function testDailyStatsFillEveryDay(): void {
		$this->insertDetection(ManualBlock::ID, 'medium', true, '203.0.113.7', null);
		$this->insertDetection(ManualBlock::ID, 'medium', false, '203.0.113.8', null);
		$this->insertDetection(SharedAddress::ID, 'high', true, '203.0.113.9', null, createdAt: time() - 2 * 86400);
		$this->insertDetection(ManualBlock::ID, 'medium', true, '203.0.113.7', null, createdAt: time() - 40 * 86400);

		$days = $this->container->get(DetectionApiController::class)->dailyStats(30)->getData()['days'];

		$this->assertCount(30, $days);
		$today = end($days);
		$this->assertSame(['enforced' => 1, 'observed' => 1], array_intersect_key($today, ['enforced' => 0, 'observed' => 0]));
		$this->assertSame(['internal' => ['enforced' => 1, 'observed' => 1]], $today['categories']);
		$this->assertSame(1, $days[27]['enforced']);
		$this->assertSame(3, array_sum(array_map(static fn (array $d): int => $d['enforced'] + $d['observed'], $days)));
		// Consecutive local days.
		$this->assertSame(86400, $days[1]['start'] - $days[0]['start']);
		$this->assertCount(90, $this->container->get(DetectionApiController::class)->dailyStats(500)->getData()['days']);
	}

	public function testBanListAndLifting(): void {
		$active = $this->banService->banManually('203.0.113.7', 1, 'test', 'first');
		$this->banService->banManually('203.0.113.8', 1, 'test', null);
		$ended = $this->banService->banManually('203.0.113.9', 1, 'test', null);
		$this->banService->lift($ended, 'test', 'done');

		$list = $this->container->get(BanApiController::class)->bans()->getData();
		$this->assertSame(2, $list['activeCount']);
		$this->assertCount(2, $list['bans']);
		$this->assertFalse($list['hasMore']);
		$this->assertTrue($list['bans'][0]['active']);
		$this->assertSame('Blocked by an administrator', $list['bans'][0]['checkName']);

		$this->assertCount(3, $this->container->get(BanApiController::class)->bans(true)->getData()['bans']);
		$page = $this->container->get(BanApiController::class)->bans(true, 2)->getData();
		$this->assertCount(2, $page['bans']);
		$this->assertTrue($page['hasMore']);

		$lifted = $this->container->get(BanApiController::class)->liftBan((string)$active->getId(), 'false alarm')->getData();
		$this->assertFalse($lifted['active']);
		$this->assertSame('ids_admin', $lifted['liftedBy']);
		$this->assertSame('false alarm', $lifted['liftNote']);
		$this->assertSame(1, $this->container->get(BanApiController::class)->bans()->getData()['activeCount']);
	}

	public function testBlocksAreSearchedByAddressReferenceAndCheck(): void {
		$first = $this->banService->banManually('203.0.113.7', 1, 'test', null);
		$this->banService->banManually('203.0.113.80', 1, 'test', null);
		$this->banService->banManually('198.51.100.0/24', 1, 'test', null);
		$this->banService->banManually('2001:db8:1:2::7', 1, 'test', null);
		$trap = $this->banService->ban(SourceKey::fromIp('192.0.2.1'), 'trap_url')->ban;
		$search = fn (string $query, bool $all = false): array => array_column($this->container->get(BanApiController::class)->bans($all, search: $query)->getData()['bans'], 'cidr');

		$this->assertSame(['203.0.113.7/32'], $search('203.0.113.7'));
		$this->assertSame(['198.51.100.0/24'], $search(' 198.51.100.44 '), 'the network that covers it');
		$this->assertEqualsCanonicalizing(['203.0.113.7/32', '203.0.113.80/32'], $search('203.0.113.'));
		$this->assertSame(['2001:db8:1:2::/64'], $search('2001:DB8:1:'));
		$this->assertSame(['203.0.113.7/32'], $search($first->getDisplayReference()));
		$this->assertContains('203.0.113.7/32', $search(strtolower(substr($first->getDisplayReference(), 0, 6))));
		$this->assertSame(['192.0.2.1/32'], $search('trap'));
		$this->assertCount(4, $search('by an administrator'));
		$this->assertSame([], $search('%'));
		$this->assertSame([], $search('no such thing'));

		$this->assertNotNull($trap);
		$this->banService->lift($trap, 'test', 'done');
		$this->assertSame([], $search('192.0.2.1'));
		$this->assertSame(['192.0.2.1/32'], $search('192.0.2.1', true));
	}

	public function testSeveralBlocksAreLiftedWithOneReason(): void {
		$ids = [];
		foreach (['203.0.113.7', '203.0.113.8', '203.0.113.9'] as $ip) {
			$ids[] = (string)$this->banService->banManually($ip, 1, 'test', null)->getId();
		}
		$data = $this->container->get(BanApiController::class)->liftBans([$ids[0], $ids[1], '999'], 'false alarm')->getData();
		$this->assertSame([$ids[0], $ids[1]], array_column($data['lifted'], 'id'));
		$this->assertSame(['false alarm', 'false alarm'], array_column($data['lifted'], 'liftNote'));
		$this->assertSame(['999'], array_column($data['failed'], 'id'));
		$this->assertSame(['203.0.113.9/32'], array_column($this->container->get(BanApiController::class)->bans()->getData()['bans'], 'cidr'));
	}

	public function testManualBlockThroughTheApi(): void {
		$response = $this->container->get(BanApiController::class)->addBan('2001:db8:1:2::7', 2, null, 'scanner');
		$this->assertSame(Http::STATUS_OK, $response->getStatus());
		$ban = $response->getData();
		$this->assertSame('2001:db8:1:2::/64', $ban['cidr']);
		$this->assertSame(2, $ban['level']);
		$this->assertSame('ids_admin', $ban['createdBy']);
		$this->assertMatchesRegularExpression('/^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/', $ban['reference']);
	}

	public function testSettingsRoundTripExportAndReset(): void {
		$response = $this->container->get(SettingsApiController::class)->updateSettings([GlobalSettings::BAN_DURATION_1 => '2h', GlobalSettings::BAN_NET_AFTER => 4]);
		$this->assertSame(Http::STATUS_OK, $response->getStatus());
		$settings = array_column($response->getData()['settings'], 'value', 'name');
		$this->assertSame(7200, $settings[GlobalSettings::BAN_DURATION_1]);
		$this->assertArrayNotHasKey(AppState::INSTALLED_AT, $settings);
		$this->assertArrayNotHasKey(GlobalSettings::LEARNING_UNTIL, $settings);
		$this->assertArrayHasKey('escalation', $response->getData()['templates']);

		$export = $this->container->get(SettingsApiController::class)->exportSettings()->getData();
		$this->assertSame(7200, $export['settings'][GlobalSettings::BAN_DURATION_1]);
		$this->assertArrayNotHasKey(AppState::INSTALLED_AT, $export['settings']);

		$this->appConfig->setValueInt(Application::APP_ID, GlobalSettings::LEARNING_UNTIL, time() + 86400);
		$this->container->get(SettingsApiController::class)->resetSettings();
		$this->assertSame(14400, $this->appSettings()->banDurations()[1]);
		$this->assertSame(3, $this->appSettings()->banNetAfter());
		// Learning mode is not a setting and survives the reset.
		$this->assertTrue($this->appSettings()->isLearning());
	}

	public function testLearningModeThroughTheApi(): void {
		$learning = $this->container->get(SettingsApiController::class)->updateLearning('start', 3)->getData();
		$this->assertTrue($learning['active']);
		$this->assertSame(3, $learning['daysLeft']);
		$this->assertFalse($this->container->get(SettingsApiController::class)->updateLearning('stop')->getData()['active']);
	}

	public function testTheApiExplainsTheLimitOfThirtyDays(): void {
		$this->container->get(SettingsApiController::class)->updateLearning('start', 25);
		$response = $this->answer(fn () => $this->container->get(SettingsApiController::class)->updateLearning('extend', 7));
		$this->assertSame(Http::STATUS_BAD_REQUEST, $response->getStatus());
		$this->assertSame('learning_limit', $response->getData()['reason']);
		$this->assertStringContainsString('Learning mode lasts at most 30 days in all, so that protection cannot stay off for long.', $response->getData()['message']);
		$this->assertSame(25, $this->container->get(SettingsApiController::class)->updateLearning('extend', 5)->getData()['daysLeft'] - 5, 'Up to the limit');
	}

	public function testScrubKeepsOrdinaryFacts(): void {
		$this->assertSame(
			['failures' => 14, 'targets' => ['alice', 'bob'], 'path' => '/.env', 'tokenIds' => [5], 'list' => ['kept']],
			DetectionPresenter::scrub(['failures' => 14, 'targets' => ['alice', 'bob'], 'path' => '/.env', 'secret' => 'x', 'tokenIds' => [5], 'list' => [self::SECRET_FINGERPRINT, 'kept']]),
		);
	}

	/**
	 * @param array<string, mixed> $facts
	 * @param list<array{type: string, enforced: bool}> $actions
	 */
	private function insertDetection(string $checkId, string $severity, bool $enforced, ?string $ip, ?string $uid, ?int $createdAt = null, array $facts = [], array $actions = []): Detection {
		$createdAt ??= time();
		$detection = new Detection();
		$detection->setCheckId($checkId);
		$detection->setSeverity($severity);
		$detection->setEnforced($enforced);
		$detection->setIp($ip);
		$detection->setNetKey($ip === null ? null : preg_replace('/\.\d+$/', '.0/24', $ip));
		$detection->setUid($uid);
		$detection->setExplanationData(['v' => 1, 'check' => $checkId, 'mode' => ['configured' => 'protect', 'effective' => $enforced ? 'protect' : 'observe', 'reason' => null], 'facts' => $facts]);
		$detection->setActionList($actions);
		$detection->setCreatedTime($createdAt);
		$detection->setLastSeenAt($createdAt);
		$detection->setHits(1);
		$detection = $this->detections->insert($detection);
		Server::get(DetectionTotals::class)->created($detection);
		return $detection;
	}
}
