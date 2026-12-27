<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Tests\Integration;

use OCA\IntrusionDetection\AdminChange\ApprovalException;
use OCA\IntrusionDetection\AdminChange\ApprovalService;
use OCA\IntrusionDetection\AdminChange\ApproverIndependence;
use OCA\IntrusionDetection\AdminChange\Approvers;
use OCA\IntrusionDetection\AdminChange\HeldChanges;
use OCA\IntrusionDetection\AppInfo\Application;
use OCA\IntrusionDetection\Config\GlobalSettings;
use OCA\IntrusionDetection\Confirm\SessionConfirmation;
use OCA\IntrusionDetection\Db\Approval;
use OCA\IntrusionDetection\Db\ApprovalMapper;
use OCA\IntrusionDetection\Takeover\Db\SecurityChangeMapper;
use OCA\IntrusionDetection\Takeover\SecurityChangeLog;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\L10N\IFactory;
use OCP\Server;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;

/**
 * One administrator cannot take over the account of another one and
 * approve their own request with it.
 */
#[Group('DB')]
class ApproverIndependenceTest extends AdminChangeTestCase {
	private ApprovalService $approvals;

	protected function setUp(): void {
		parent::setUp();
		$this->approvals = Server::get(ApprovalService::class);
		$this->requireApproval();
	}

	/**
	 * @return array<string, array{string, string, int, bool}>
	 */
	public static function changes(): array {
		return [
			'the requester set a new password' => ['password_changed', SecurityChangeLog::VIA_ADMIN, 60, false],
			'a new email address' => ['email_changed', SecurityChangeLog::VIA_ADMIN, 3600, false],
			'the second factor turned off' => ['second_factor_disabled', SecurityChangeLog::VIA_ADMIN, 6 * 86400, false],
			'one of the second factors removed' => ['second_factor_removed', SecurityChangeLog::VIA_ADMIN, 60, false],
			'a second factor set up for the account' => ['second_factor_added', SecurityChangeLog::VIA_ADMIN, 60, false],
			'more than 7 days ago' => ['password_changed', SecurityChangeLog::VIA_ADMIN, 7 * 86400 + 60, true],
			'an app password revoked' => ['app_password_revoked', SecurityChangeLog::VIA_ADMIN, 60, true],
			'by the account itself' => ['password_changed', SecurityChangeLog::VIA_SELF, 60, true],
			'by email reset' => ['password_changed', SecurityChangeLog::VIA_RESET, 60, true],
			'on the server' => ['password_changed', SecurityChangeLog::VIA_OCC, 60, true],
		];
	}

	#[DataProvider('changes')]
	public function testAnAccountWhoseCredentialsSomeoneElseChangedDoesNotApprove(string $type, string $via, int $ago, bool $approves): void {
		$id = $this->requestBob();
		$this->change($this->carol, $type, $via, time() - $ago, $this->alice);
		if ($approves) {
			$this->assertSame(Approval::STATUS_APPROVED, $this->approvals->approve($id, $this->carol, ApprovalService::VIA_WEB)->getStatus());
			return;
		}
		$refused = $this->refusal(fn () => $this->approvals->approve($id, $this->carol, ApprovalService::VIA_WEB));
		$this->assertSame(ApprovalException::CREDENTIALS_CHANGED, $refused->reason);
		$this->assertFalse($this->inGroup('admin', $this->bob));
		$this->assertTrue($this->approvals->find($id)->isPending(), 'The request still waits');
		$this->assertSame(Approval::STATUS_REJECTED, $this->approvals->reject($id, $this->carol, ApprovalService::VIA_WEB)->getStatus(), 'Stopping a request stays possible');
	}

	public function testItDoesNotMatterWhoElseMadeTheChange(): void {
		$id = $this->requestBob();
		$this->change($this->carol, 'password_changed', SecurityChangeLog::VIA_ADMIN, time() - 60, $this->dave);
		$this->assertSame(ApprovalException::CREDENTIALS_CHANGED, $this->refusal(fn () => $this->approvals->approve($id, $this->carol, ApprovalService::VIA_WEB))->reason);
	}

	public function testAWaitingLoginOnlyMindsChangesByItsOwnAccount(): void {
		$login = $this->approvals->requestLogin($this->user($this->alice), '203.0.113.7', 600);
		$this->assertNotNull($login);
		$this->change($this->carol, 'password_changed', SecurityChangeLog::VIA_ADMIN, time() - 60, $this->dave);
		$this->assertNull($this->approvals->doubt($login, $this->carol));
		$this->change($this->carol, 'password_changed', SecurityChangeLog::VIA_ADMIN, time() - 30, $this->alice);
		$this->assertSame(ApprovalException::CREDENTIALS_CHANGED, $this->approvals->doubt($login, $this->carol)?->reason);
	}

	public function testTheMessageSaysHowToProceed(): void {
		$l = Server::get(IFactory::class)->get(Application::APP_ID, 'en');
		$id = $this->requestBob();
		$this->change($this->carol, 'password_changed', SecurityChangeLog::VIA_ADMIN, time() - 60, $this->alice);
		$command = 'occ intrusion:approvals:decide ' . $id . ' --approve --as=<uid> --force';
		$text = $this->refusal(fn () => $this->approvals->approve($id, $this->carol, ApprovalService::VIA_WEB))->describe($l);
		$this->assertStringContainsString('in the last 7 days', $text);
		$this->assertStringContainsString('Another administrator can approve it, or', $text);
		$this->assertStringContainsString($command, $text);

		$this->takeOverEveryoneElse();
		$text = $this->refusal(fn () => $this->approvals->approve($id, $this->carol, ApprovalService::VIA_WEB))->describe($l);
		$this->assertStringContainsString('No other administrator can approve it at the moment.', $text);
		$this->assertStringContainsString($command, $text);
	}

	public function testTheOneWhoAsksIsToldWhenNobodyCanApprove(): void {
		$change = ['op' => HeldChanges::SETTINGS, 'values' => [GlobalSettings::ENABLED => false]];
		$this->assertSame(ApprovalException::HELD, $this->refusal(fn () => $this->approvals->hold($change, $this->alice))->reason);
		$this->takeOverEveryoneElse();
		$this->assertSame(ApprovalException::HELD_NO_APPROVER, $this->refusal(fn () => $this->approvals->hold($change, $this->alice))->reason);
	}

	/**
	 * @return array<string, array{bool, string, bool}>
	 */
	public static function logins(): array {
		return [
			'approved by the one who asks' => [true, 'alice', true],
			'approved by another administrator' => [true, 'dave', false],
			'confirmed before the request was kept, by the one who asks' => [false, 'alice', true],
			'confirmed before the request was kept, by another administrator' => [false, 'dave', false],
		];
	}

	#[DataProvider('logins')]
	public function testASessionTheRequesterLetInDoesNotApprove(bool $kept, string $by, bool $refused): void {
		$this->group('admin')->addUser($this->user($this->dave));
		$login = $this->approvals->requestLogin($this->user($this->carol), '203.0.113.7', 600);
		$this->assertNotNull($login);
		$this->approvals->approve((string)$login->getId(), $this->$by, ApprovalService::VIA_WEB);
		$grant = $this->approvals->find($this->requestBob());

		$session = $this->createMock(SessionConfirmation::class);
		$session->method('loginApproval')->with($this->carol)->willReturn($kept ? (string)$login->getId() : '');
		$independence = $this->independence($session);
		$this->assertSame($refused ? ApprovalException::LOGIN_APPROVED : null, $independence->doubt($grant, $this->carol, true));
		$this->assertNull($independence->doubt($grant, $this->carol, false), 'occ --as names an account, without its session');
	}

	public function testALoginConfirmedInAnotherWayApproves(): void {
		$login = $this->approvals->requestLogin($this->user($this->carol), '203.0.113.7', 600);
		$this->approvals->approve((string)$login?->getId(), $this->alice, ApprovalService::VIA_WEB);
		$grant = $this->approvals->find($this->requestBob());
		$session = $this->createMock(SessionConfirmation::class);
		$session->method('loginApproval')->willReturn(null);
		$this->assertNull($this->independence($session)->doubt($grant, $this->carol, true), 'She logged in again with her second factor');
	}

	private function independence(SessionConfirmation $session): ApproverIndependence {
		return new ApproverIndependence(Server::get(SecurityChangeLog::class), Server::get(ApprovalMapper::class), $session, Server::get(Approvers::class), Server::get(ITimeFactory::class));
	}

	private function requestBob(): string {
		$this->act($this->alice);
		$this->addAsWeb('admin', $this->bob);
		[$approval] = $this->approvals->list(true, 10, Approval::KIND_ADMIN_GRANT);
		return (string)$approval->getId();
	}

	private function takeOverEveryoneElse(): void {
		foreach (Server::get(Approvers::class)->except([$this->alice]) as $user) {
			$this->change($user->getUID(), 'password_changed', SecurityChangeLog::VIA_ADMIN, time() - 60, $this->alice);
		}
	}

	private function refusal(\Closure $decide): ApprovalException {
		try {
			$decide();
		} catch (ApprovalException $e) {
			return $e;
		}
		$this->fail('It was not refused');
	}

	private function change(string $uid, string $type, string $via, int $at, string $actor): void {
		Server::get(SecurityChangeMapper::class)->insert([
			'uid' => $uid, 'type' => $type, 'via' => $via, 'actor_uid' => match ($via) {
				SecurityChangeLog::VIA_ADMIN => $actor,
				SecurityChangeLog::VIA_SELF => $uid,
				default => null,
			},
			'old_value_hint' => null, 'new_value_hint' => null, 'notify_to' => null, 'ref_id' => null, 'detail' => null,
			'session_token_id' => null, 'ip' => '203.0.113.7', 'created_at' => $at,
		]);
	}
}
