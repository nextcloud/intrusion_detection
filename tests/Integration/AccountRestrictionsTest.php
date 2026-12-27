<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Tests\Integration;

use OCA\IntrusionDetection\Admin\AccountRestrictions;
use OCA\IntrusionDetection\Admin\LookupService;
use OCA\IntrusionDetection\AdminChange\ActorResolver;
use OCA\IntrusionDetection\AdminChange\AdminGrantGate;
use OCA\IntrusionDetection\AppInfo\Application;
use OCA\IntrusionDetection\Audit\AuditLogger;
use OCA\IntrusionDetection\Check\Checks\BreachedPassword\BreachedPasswordDetector;
use OCA\IntrusionDetection\Command\User;
use OCA\IntrusionDetection\Config\UserKeys;
use OCA\IntrusionDetection\Confirm\SessionConfirmation;
use OCA\IntrusionDetection\Controller\AccountRestrictionsController;
use OCA\IntrusionDetection\Explain\DateFormatter;
use OCA\IntrusionDetection\KnownDevice\KnownDevices;
use OCA\IntrusionDetection\Response\AccountProtection;
use OCA\IntrusionDetection\Response\PasswordChangeService;
use OCP\AppFramework\Http;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\Attribute\PasswordConfirmationRequired;
use OCP\AppFramework\OCS\OCSNotFoundException;
use OCP\Config\IUserConfig;
use OCP\EventDispatcher\IEventDispatcher;
use OCP\IGroupManager;
use OCP\IL10N;
use OCP\IRequest;
use OCP\IUserManager;
use OCP\L10N\IFactory;
use OCP\Log\Audit\CriticalActionPerformedEvent;
use OCP\Server;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Component\Console\Input\ArrayInput;
use Symfony\Component\Console\Output\BufferedOutput;

/**
 * What the lookup shows as applying to an account, and ending it from the
 * admin page: the same as `occ intrusion:user`, except that administrators
 * do not end alone what holds their own account.
 */
#[Group('DB')]
class AccountRestrictionsTest extends AccountTestCase {
	private IL10N $l;
	private bool $fourEyes = false;
	private bool $proven = false;
	/** @var list<string> */
	private array $audited = [];
	private \Closure $listener;

	protected function setUp(): void {
		parent::setUp();
		$this->l = Server::get(IFactory::class)->get(Application::APP_ID, 'en');
		$this->listener = function (CriticalActionPerformedEvent $event): void {
			$this->audited[] = vsprintf($event->getLogMessage(), $event->getParameters());
		};
		Server::get(IEventDispatcher::class)->addListener(CriticalActionPerformedEvent::class, $this->listener);
	}

	protected function tearDown(): void {
		Server::get(IEventDispatcher::class)->removeListener(CriticalActionPerformedEvent::class, $this->listener);
		parent::tearDown();
	}

	public function testNothingIsShownWhenNothingApplies(): void {
		$this->assertSame([], $this->restrictions()->present($this->newUser('ids-restr')->getUID(), 'admin', $this->l));
	}

	public function testEachKindIsShownAndEndedLikeWithOccAndWithTheSameAuditEntry(): void {
		$alice = $this->newUser('ids-restr')->getUID();
		$admin = $this->newUser('ids-restr-admin');
		$this->restrict($alice);
		$shown = $this->restrictions()->present($alice, $admin->getUID(), $this->l);
		$this->assertSame(['password_change', 'protection', 'breached_password'], array_column($shown, 'kind'));
		$this->assertSame([true, true, true], array_column($shown, 'canEnd'));
		$lookup = fn (): array => Server::get(LookupService::class)->lookup($alice, $this->l, $admin->getUID())['restrictions'];
		$this->assertSame([], $lookup(), 'Read-only access does not show them');
		Server::get(IGroupManager::class)->get('admin')?->addUser($admin);
		$this->assertSame($shown, $lookup(), 'Looking the account up shows them');

		$this->sessionUser = $admin;
		$this->audited = [];
		foreach (['password_change', 'protection', 'breached_password'] as $left => $kind) {
			$answer = $this->controller()->end($kind, $alice);
			$this->assertSame(Http::STATUS_OK, $answer->getStatus());
			$this->assertTrue($answer->getData()['ended'], $kind);
			$this->assertCount(2 - $left, $answer->getData()['restrictions']);
			$this->assertFalse($this->controller()->end($kind, $alice)->getData()['ended'], $kind . ' a second time');
		}
		$this->assertFalse(Server::get(PasswordChangeService::class)->isRequired($alice));
		$this->assertFalse(Server::get(AccountProtection::class)->isProtected($alice));
		$this->assertFalse(Server::get(BreachedPasswordDetector::class)->isBreached($alice));
		$fromPage = $this->audited;
		$this->assertCount(3, $fromPage);
		$this->assertStringContainsString($admin->getUID(), $fromPage[0]);

		$this->restrict($alice);
		$this->audited = [];
		$command = new User(Server::get(IUserManager::class), $this->restrictions(), $this->l);
		foreach (['--clear-forced-change', '--end-protection', '--reset-breach-check'] as $option) {
			$command->run(new ArrayInput(['uid' => $alice, $option => true]), new BufferedOutput());
		}
		$this->assertSame(str_replace($admin->getUID(), 'occ', $fromPage), $this->audited);
	}

	public function testWithFourEyesApprovalNobodyEndsWhatHoldsTheirOwnAccount(): void {
		$this->fourEyes = true;
		$this->proven = true;
		$this->assertOwnAccountIsRefused(AccountRestrictions::REFUSED_FOUR_EYES);

		$other = $this->newUser('ids-restr-other');
		$own = $this->sessionUser->getUID();
		$this->sessionUser = $other;
		$this->assertTrue($this->controller()->end('protection', $own)->getData()['ended'], 'Another administrator can');
	}

	public function testALoginThatProvedOnlyThePasswordDoesNotEndWhatHoldsItsOwnAccount(): void {
		$this->assertOwnAccountIsRefused(AccountRestrictions::REFUSED_WEAK_LOGIN);
		$this->proven = true;
		$this->assertTrue($this->controller()->end('protection', $this->sessionUser->getUID())->getData()['ended']);
	}

	public function testForgettingOnesOwnDevicesIsNeverHeldBack(): void {
		$this->fourEyes = true;
		$this->assertNull($this->restrictions()->refusal('admin', AccountRestrictions::REMEMBERED_DEVICES, 'admin'));
	}

	public function testAnUnknownAccountIsNotFound(): void {
		$this->sessionUser = $this->newUser('ids-restr-admin');
		$this->expectException(OCSNotFoundException::class);
		$this->controller()->end('protection', 'ids-nobody-here');
	}

	public function testItIsForAdministratorsAndNeedsThePassword(): void {
		$method = new \ReflectionMethod(AccountRestrictionsController::class, 'end');
		$this->assertCount(1, $method->getAttributes(PasswordConfirmationRequired::class));
		$this->assertSame([], $method->getAttributes(NoAdminRequired::class));
	}

	private function assertOwnAccountIsRefused(string $reason): void {
		$this->sessionUser = $this->newUser('ids-restr-admin');
		$own = $this->sessionUser->getUID();
		$this->restrict($own);
		foreach (['password_change', 'protection', 'breached_password'] as $kind) {
			$answer = $this->controller()->end($kind, $own);
			$this->assertSame(Http::STATUS_BAD_REQUEST, $answer->getStatus(), $kind);
			$this->assertSame($reason, $answer->getData()['reason'], $kind);
		}
		foreach ($this->restrictions()->present($own, $own, $this->l) as $shown) {
			$this->assertFalse($shown['canEnd']);
			$this->assertNotNull($shown['refusal']);
		}
		$this->assertTrue(Server::get(AccountProtection::class)->isProtected($own));
		$this->assertTrue(Server::get(PasswordChangeService::class)->isRequired($own));
	}

	private function restrict(string $uid): void {
		Server::get(AccountProtection::class)->protect($uid, time() + 3600);
		Server::get(PasswordChangeService::class)->require($uid);
		$config = Server::get(IUserConfig::class);
		$config->setValueBool($uid, Application::APP_ID, UserKeys::BREACHED, true);
		$config->setValueInt($uid, Application::APP_ID, UserKeys::BREACH_CHECKED_AT, time());
	}

	private function restrictions(): AccountRestrictions {
		$fourEyes = $this->createMock(AdminGrantGate::class);
		$fourEyes->method('isRequired')->willReturn($this->fourEyes);
		$confirmation = $this->createMock(SessionConfirmation::class);
		$confirmation->method('isProven')->willReturn($this->proven);
		return new AccountRestrictions(
			Server::get(AccountProtection::class),
			Server::get(BreachedPasswordDetector::class),
			Server::get(PasswordChangeService::class),
			Server::get(KnownDevices::class),
			$fourEyes,
			$confirmation,
			Server::get(DateFormatter::class),
			Server::get(AuditLogger::class),
		);
	}

	private function controller(): AccountRestrictionsController {
		return new AccountRestrictionsController(
			$this->createMock(IRequest::class),
			$this->l,
			new ActorResolver($this->userSession),
			$this->restrictions(),
			Server::get(IUserManager::class),
		);
	}
}
