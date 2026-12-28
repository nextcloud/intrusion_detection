<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Tests\Integration;

use OC\AppFramework\Bootstrap\RegistrationContext;
use OC\AppFramework\DependencyInjection\DIContainer;
use OC\AppFramework\Utility\SimpleContainer;
use OC\Session\Memory;
use OC\User\Session;
use OCA\IntrusionDetection\AppInfo\Application;
use OCA\IntrusionDetection\Check\Checks\InjectionProbe\PayloadResponder;
use OCA\IntrusionDetection\Check\Checks\TrapUrl\TrapResponder;
use OCA\IntrusionDetection\Confirm\ConfirmationStatus;
use OCA\IntrusionDetection\Confirm\StepUpState;
use OCA\IntrusionDetection\Guard\CredentialUseGuard;
use OCA\IntrusionDetection\Login\CoreSession;
use OCA\IntrusionDetection\Login\SessionMarkers;
use OCA\IntrusionDetection\SessionState\Rules\StepUpRule;
use OCA\IntrusionDetection\SessionState\SessionGate;
use OCP\ISession;
use OCP\Server;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use Psr\Log\LoggerInterface;

/**
 * A request as core runs it: the guards build their services before the
 * session starts, and the session's checks run later in the same request,
 * on the same services.
 */
#[Group('DB')]
class SessionStartTest extends AccountTestCase {
	private DIContainer $appContainer;
	private DIContainer $container;
	private ISession $sessionBefore;
	private bool $lazyBefore;

	protected function setUp(): void {
		parent::setUp();
		$this->lazyBefore = SimpleContainer::$useLazyObjects;
		// PHP 8.3 has no lazy objects, and enable_lazy_objects can switch them off: a service then gets what it needs at once.
		SimpleContainer::$useLazyObjects = false;
		$this->sessionBefore = $this->users()->getSession();
		$this->users()->setSession(new Memory());

		$this->appContainer = \OC::$server->getRegisteredAppContainer(Application::APP_ID);
		// The container registers itself as the app's.
		$this->container = new DIContainer(Application::APP_ID);
		$app = new Application();
		$registration = new RegistrationContext(Server::get(LoggerInterface::class));
		$app->register($registration->for(Application::APP_ID));
		$registration->delegateContainerRegistrations([Application::APP_ID => $app]);
	}

	protected function tearDown(): void {
		\OC::$server->registerAppContainer(Application::APP_ID, $this->appContainer);
		$this->users()->setSession($this->sessionBefore);
		SimpleContainer::$useLazyObjects = $this->lazyBefore;
		parent::tearDown();
	}

	/**
	 * @return array<string, array{class-string}>
	 */
	public static function builtByGuards(): array {
		return [
			'an injection probe' => [PayloadResponder::class],
			'a trap address' => [TrapResponder::class],
			'credentials' => [CredentialUseGuard::class],
		];
	}

	/**
	 * @param class-string $service
	 */
	#[DataProvider('builtByGuards')]
	public function testAnUnconfirmedLoginIsHeldWhateverAGuardBuilt(string $service): void {
		$this->container->get($service);
		$user = $this->newUser('ids-start');
		$pending = new StepUpState($user->getUID(), ConfirmationStatus::Pending, ['flagged_source'], time() - 60, time() + 840, '198.51.100.7', ['email_code']);
		$this->sessionStarts([
			'user_id' => $user->getUID(),
			'token-id' => 42,
			SessionMarkers::SESSION_KEY => [SessionMarkers::STEP_UP => $pending->toArray()],
		]);

		$block = $this->container->get(SessionGate::class)->decideDav('PROPFIND', '/remote.php/dav/files/' . $user->getUID() . '/');

		$this->assertSame(StepUpRule::ERROR, $block?->error, 'The login that waits for its confirmation is blocked');
		$this->assertSame(42, $this->container->get(CoreSession::class)->loginTokenId());
	}

	public function testMarkersAreWrittenToTheStartedSession(): void {
		$this->container->get(PayloadResponder::class);
		$session = $this->sessionStarts([]);

		$this->assertTrue($this->container->get(SessionMarkers::class)->set(SessionMarkers::PASSWORD_CHANGE, ['by' => 'test']));

		$this->assertSame([SessionMarkers::PASSWORD_CHANGE => ['by' => 'test']], $session->get(SessionMarkers::SESSION_KEY));
	}

	/**
	 * What core does after the guards ran.
	 *
	 * @param array<string, mixed> $data
	 */
	private function sessionStarts(array $data): ISession {
		$session = new Memory();
		foreach ($data as $key => $value) {
			$session->set($key, $value);
		}
		$this->users()->setSession($session);
		return $session;
	}

	private function users(): Session {
		return Server::get(Session::class);
	}
}
