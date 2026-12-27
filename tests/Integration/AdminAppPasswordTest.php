<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Tests\Integration;

use OC\Authentication\Token\IToken;
use OC\Memcache\ArrayCache;
use OC\Settings\AuthorizedGroup;
use OC\Settings\AuthorizedGroupMapper;
use OCA\IntrusionDetection\AdminChange\DelegatedGroups;
use OCA\IntrusionDetection\Audit\AuditLogger;
use OCA\IntrusionDetection\Cache\Caches;
use OCA\IntrusionDetection\Check\Checks\AdminAppPassword\AdminAppPassword;
use OCA\IntrusionDetection\Config\GlobalSettings;
use OCA\IntrusionDetection\Confirm\AdminAppPasswords;
use OCA\IntrusionDetection\Confirm\Administrators;
use OCA\IntrusionDetection\Confirm\IConfirmationMethod;
use OCA\IntrusionDetection\Crypto\Fingerprinter;
use OCA\IntrusionDetection\Dav\RemoteSessionCheck;
use OCA\IntrusionDetection\Db\DetectionMapper;
use OCA\IntrusionDetection\Listener\Login\AdminAppPasswordStep;
use OCA\IntrusionDetection\Listener\Login\HistoryStep;
use OCA\IntrusionDetection\Login\CoreSession;
use OCA\IntrusionDetection\Login\LoginGate;
use OCA\IntrusionDetection\Login\RequestContext;
use OCA\IntrusionDetection\LoginHistory\LoginHistory;
use OCA\IntrusionDetection\Net\SourceKey;
use OCA\IntrusionDetection\Notification\UserAlerts;
use OCA\IntrusionDetection\Response\ResponseEngine;
use OCA\IntrusionDetection\SessionState\RequestTarget;
use OCA\IntrusionDetection\SessionState\Rules\AdminAppPasswordRule;
use OCA\IntrusionDetection\SessionState\Rules\StepUpRule;
use OCA\IntrusionDetection\SessionState\SessionBlock;
use OCA\IntrusionDetection\SessionState\SessionGate;
use OCA\IntrusionDetection\SessionState\SessionStateRules;
use OCA\IntrusionDetection\Tests\LoginSteps;
use OCA\IntrusionDetection\Tests\Unit\Cache\FixedCaches;
use OCA\IntrusionDetection\TrustedNetwork\TrustedNetworks;
use OCP\AppFramework\Http;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IGroupManager;
use OCP\IUser;
use OCP\Server;
use OCP\User\Events\UserLoggedInEvent;
use PHPUnit\Framework\Attributes\Group;
use Psr\Log\LoggerInterface;
use Sabre\DAV\Exception\NotAuthenticated;

/**
 * "Administrators use app passwords from known networks only": an app
 * password of an administrator is refused outside the trusted networks
 * and the account's own, at every request; the administrator is told and
 * can allow the network. Nothing else changes.
 */
#[Group('DB')]
class AdminAppPasswordTest extends PersonalApiTestCase {
	private const OFFICE = '192.0.2.0/24';
	private const INSIDE = '192.0.2.40';
	private const OUTSIDE = '203.0.113.9';

	private IUser $admin;
	private RequestContext $context;
	private ?Caches $caches = null;
	private string $scriptName = '/index.php';

	protected function setUp(): void {
		parent::setUp();
		$this->admin = $this->user('ids-adminapp', 'admin@example.com');
		Server::get(IGroupManager::class)->get('admin')?->addUser($this->admin);
		$this->settingsEditor()->setGlobal(GlobalSettings::RISKY_NETWORK_OFFICE_NETWORKS, [self::OFFICE]);
		$this->context = new RequestContext();
		$this->request->method('getScriptName')->willReturnCallback(fn (): string => $this->scriptName);
		$this->remoteAddress = self::OUTSIDE;
	}

	public function testOffByDefault(): void {
		$this->useAppPassword($this->admin);
		$queries = $this->executed();
		$this->assertNull($this->decide());
		$this->assertSame(0, $this->executed() - $queries, 'Switched off, it costs nothing');
	}

	public function testRefusedOutsideTheKnownNetworksAndToldOnce(): void {
		$this->switchOn();
		$token = $this->useAppPassword($this->admin);

		$block = $this->decide();
		$this->assertSame(AdminAppPasswordRule::ERROR, $block?->error);
		$this->assertSame(StepUpRule::DAV_HEADER, $block->davHeader, 'Refused like other apps that cannot confirm');
		$this->assertNull($block->redirectUrl);
		$this->assertTrue($this->tokenExists($token['id']), 'Only the use is refused');
		$this->assertNotNull($this->sessionUser);

		// The app tries again, from another address of the network too.
		$this->decide();
		$this->remoteAddress = '203.0.113.77';
		$this->assertNotNull($this->decide());
		$detections = $this->detectionsOf(AdminAppPassword::ID);
		$this->assertCount(1, $detections, 'Once per network and hour');
		$this->assertSame($this->admin->getUID(), $detections[0]->getUid());
		$this->assertSame(1, $detections[0]->getHits());
		$this->assertSame($token['id'], $detections[0]->getExplanationData()['facts']['tokenId']);
		$this->assertStringNotContainsString($token['secret'], (string)json_encode($detections[0]->getExplanationData()));
		$told = array_column($detections[0]->getActionList(), null, 'type')['notify_user'];
		$this->assertTrue($told['enforced']);
		$this->assertSame(UserAlerts::BELL_SENT, $told['ref']['bell']);

		$this->remoteAddress = '198.51.100.20';
		$this->assertNotNull($this->decide());
		$this->assertCount(2, $this->detectionsOf(AdminAppPassword::ID), 'Another network is told on its own');
	}

	public function testRecordedOncePerNetworkWithAMemoryCache(): void {
		$this->caches = new FixedCaches(new ArrayCache());
		$this->switchOn();
		$this->useAppPassword($this->admin);
		$this->decide();
		$queries = $this->executed();
		$this->assertNotNull($this->decide());
		$this->assertLessThanOrEqual(1, $this->executed() - $queries, 'A repeated refusal reads the account\'s networks only');
		$this->assertCount(1, $this->detectionsOf(AdminAppPassword::ID));
	}

	public function testKnownNetworksWork(): void {
		$this->switchOn();
		$this->useAppPassword($this->admin);
		$this->remoteAddress = self::INSIDE;
		$queries = $this->executed();
		$this->assertNull($this->decide(), 'A trusted network');
		$this->assertSame(0, $this->executed() - $queries);

		$this->remoteAddress = self::OUTSIDE;
		$this->trustedNetwork($this->admin, '203.0.113.200');
		$this->assertNull($this->decide(), 'A network the administrator trusts');
		$this->assertSame([], $this->detectionsOf(AdminAppPassword::ID));
	}

	public function testYesAllowsTheNetwork(): void {
		$this->switchOn();
		$this->useAppPassword($this->admin);
		$this->assertNotNull($this->decide());
		$detection = $this->detectionsOf(AdminAppPassword::ID)[0];

		$this->browser($this->admin);
		$this->assertSame(Http::STATUS_OK, $this->controller()->confirm((string)$detection->getId())->getStatus());

		$this->useAppPassword($this->admin);
		$this->assertNull($this->decide());
	}

	public function testNoRevokesTheAppPasswords(): void {
		$this->switchOn();
		$phone = $this->useAppPassword($this->admin);
		$this->decide();
		$this->travel(AdminAppPasswords::INTERVAL + 1);
		$laptop = $this->useAppPassword($this->admin);
		$this->decide();
		$detections = $this->detectionsOf(AdminAppPassword::ID);
		$this->assertCount(1, $detections, 'One question per network');

		$this->remoteAddress = self::INSIDE;
		$this->browser($this->admin);
		$this->assertSame(Http::STATUS_OK, $this->controller()->deny((string)$detections[0]->getId())->getStatus());

		$this->assertFalse($this->tokenExists($phone['id']));
		$this->assertFalse($this->tokenExists($laptop['id']));
	}

	public function testTheBrowserAndOtherAccountsAreNotAffected(): void {
		$this->switchOn();
		$this->startSession($this->admin);
		$this->assertNull($this->decide(), 'A browser session has no app password');

		$this->useAppPassword($this->user('ids-adminapp-user', null));
		$queries = $this->executed();
		$this->assertNull($this->decide());
		$this->assertLessThanOrEqual(2, $this->executed() - $queries, 'The groups of the account, and the delegations');
	}

	public function testDelegatedAdministrationCounts(): void {
		$this->switchOn();
		$groups = Server::get(IGroupManager::class);
		$gid = 'ids-adminapp-' . bin2hex(random_bytes(4));
		$carol = $this->user('ids-adminapp-carol', null);
		$groups->createGroup($gid)?->addUser($carol);
		$row = new AuthorizedGroup();
		$row->setGroupId($gid);
		$row->setClass('OCA\\Settings\\Settings\\Admin\\Server');
		$row = Server::get(AuthorizedGroupMapper::class)->insert($row);
		try {
			$this->useAppPassword($carol);
			$this->assertNotNull($this->decide());
		} finally {
			Server::get(AuthorizedGroupMapper::class)->delete($row);
			$groups->get($gid)?->delete();
		}
	}

	public function testARefusedUseIsNoLoginThatWentThrough(): void {
		$this->switchOn();
		$this->useAppPassword($this->admin);
		$this->loginEvent($this->admin);

		$source = SourceKey::fromIp(self::OUTSIDE);
		$this->assertCount(1, $this->history()->forUser($this->admin->getUID(), 0));
		$this->assertSame(LoginHistory::STEP_UP_REFUSED, $this->history()->forUser($this->admin->getUID(), 0)[0]->stepUp);
		$this->assertFalse($this->history()->wentThroughFrom($this->admin->getUID(), $source->netKey, 0), 'The network does not become a usual one');
		$this->assertNull($this->history()->refusedAround($this->admin->getUID(), time()), 'The app password is not taken for the session of a refused login');
	}

	public function testRemoteEndpointsWithoutThePluginsRefuseItAtTheLogin(): void {
		$this->switchOn();
		$this->useAppPassword($this->admin);
		$this->scriptName = '/remote.php';
		try {
			$this->loginEvent($this->admin);
			$this->fail('The login must not reach the endpoint');
		} catch (NotAuthenticated $e) {
			$this->assertSame(AdminAppPasswordRule::MESSAGE, $e->getMessage());
		}
		$this->assertCount(1, $this->detectionsOf(AdminAppPassword::ID));

		// An app that keeps its session is refused before the endpoint runs.
		$this->assertNotNull($this->remoteCheck()->atBoot());
		$this->remoteAddress = self::INSIDE;
		$this->assertNull($this->remoteCheck()->atBoot());
	}

	public function testTheAdministratorSeesWhoWouldBeRefusedBeforeSwitchingItOn(): void {
		$now = time();
		$this->useAppPassword($this->admin);
		foreach ([self::OUTSIDE, self::INSIDE, '198.51.100.20'] as $address) {
			$this->remoteAddress = $address;
			$this->loginEvent($this->admin);
		}
		$this->trustedNetwork($this->admin, '198.51.100.77');
		$bob = $this->user('ids-adminapp-bob', null);
		$this->remoteAddress = '203.0.113.50';
		$this->useAppPassword($bob);
		$this->loginEvent($bob);

		$unknown = array_values(array_filter($this->appPasswords()->unknownNetworks(), fn (array $use): bool => in_array($use['uid'], [$this->admin->getUID(), $bob->getUID()], true)));
		$this->assertCount(1, $unknown);
		$this->assertSame([$this->admin->getUID(), '203.0.113.0/24'], [$unknown[0]['uid'], $unknown[0]['network']]);
		$this->assertGreaterThanOrEqual($now, $unknown[0]['lastUsedAt']);
	}

	private function switchOn(): void {
		$this->settingsEditor()->setGlobal(GlobalSettings::ADMIN_APP_PASSWORD_NETWORKS_ONLY, true);
	}

	/**
	 * A request that core logged in with an app password.
	 *
	 * @return array{id: int, secret: string}
	 */
	private function useAppPassword(IUser $user): array {
		$token = $this->token($user, IToken::PERMANENT_TOKEN, 'Calendar app');
		$this->session->clear();
		$this->session->id = bin2hex(random_bytes(32));
		$this->session->set('app_password', $token['secret']);
		$this->session->set('token-id', $token['id']);
		$this->sessionUser = $user;
		$this->setBasicCredentials($user->getUID(), $token['secret']);
		return $token;
	}

	private function browser(IUser $user): void {
		$this->session->clear();
		$this->startSession($user);
		$this->service()->proved($user->getUID(), IConfirmationMethod::SECOND_FACTOR);
	}

	private function loginEvent(IUser $user): void {
		$steps = [
			AdminAppPasswordStep::class => new AdminAppPasswordStep($this->appPasswords()),
			HistoryStep::class => new HistoryStep($this->history()),
			AdminAppPasswords::class => $this->appPasswords(),
			CoreSession::class => $this->coreSession,
		];
		$container = LoginSteps::withRequest(new OverridingContainer($steps), $this->request, $this->addresses(), $this->context);
		$listener = new class($this->appSettings(), Server::get(\OCA\IntrusionDetection\State\HotState::class), $this->context, new LoginGate($this->noCaches(), $this->coreSession, Server::get(Fingerprinter::class)), Server::get(ITimeFactory::class), $container, Server::get(LoggerInterface::class)) extends \OCA\IntrusionDetection\Listener\LoginListener {
			#[\Override]
			protected function steps(): array {
				return [AdminAppPasswordStep::class, HistoryStep::class];
			}
		};
		$listener->handle(new UserLoggedInEvent($user, $user->getUID(), (string)$this->session->get('app_password'), true));
	}

	private function decide(): ?SessionBlock {
		return $this->rules()->check($this->state, RequestTarget::dav('PUT', '/remote.php/dav/files/x/a.txt'));
	}

	private function rules(): SessionStateRules {
		return new SessionStateRules(
			new OverridingContainer([
				AdminAppPasswordRule::class => new AdminAppPasswordRule($this->appPasswords(), $this->coreSession, $this->addresses(), $this->userSession, $this->request),
				StepUpRule::class => $this->rule(),
			]),
			Server::get(LoggerInterface::class),
			$this->context,
			$this->request,
			$this->appSettings(),
			$this->coreSession,
		);
	}

	private function remoteCheck(): RemoteSessionCheck {
		return new RemoteSessionCheck($this->request, new SessionGate($this->rules(), $this->state, $this->userSession, $this->request, Server::get(LoggerInterface::class)), $this->state, $this->appSettings(), $this->coreSession);
	}

	private function appPasswords(): AdminAppPasswords {
		return new AdminAppPasswords(
			$this->appSettings(),
			new Administrators(Server::get(IGroupManager::class), new DelegatedGroups(Server::get(AuthorizedGroupMapper::class), Server::get(LoggerInterface::class))),
			Server::get(TrustedNetworks::class),
			$this->caches ?? $this->noCaches(),
			Server::get(ITimeFactory::class),
			new OverridingContainer([
				ResponseEngine::class => $this->engine(),
				DetectionMapper::class => Server::get(DetectionMapper::class),
				LoginHistory::class => $this->history(),
			]),
			Server::get(AuditLogger::class),
			Server::get(LoggerInterface::class),
		);
	}

	/**
	 * The recorded detections happened this many seconds earlier.
	 */
	private function travel(int $seconds): void {
		$qb = $this->db->getQueryBuilder();
		$qb->update(DetectionMapper::TABLE)
			->set('last_seen_at', $qb->createNamedParameter(time() - $seconds))
			->where($qb->expr()->eq('check_id', $qb->createNamedParameter(AdminAppPassword::ID)))
			->executeStatement();
	}

	private function executed(): int {
		return $this->db->getInner()->getStats()['executed'];
	}
}
