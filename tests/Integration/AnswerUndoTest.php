<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Tests\Integration;

use OCA\IntrusionDetection\AppInfo\Application;
use OCA\IntrusionDetection\Check\Checks\SecondFactorFailed\SecondFactorFailed;
use OCA\IntrusionDetection\Check\Checks\TrapUrl\TrapUrl;
use OCA\IntrusionDetection\Check\Checks\UserDenied\UserDenied;
use OCA\IntrusionDetection\Check\Checks\UserDenied\UserDeniedFacts;
use OCA\IntrusionDetection\Confirm\IConfirmationMethod;
use OCA\IntrusionDetection\Db\Ban;
use OCA\IntrusionDetection\Db\BanMapper;
use OCA\IntrusionDetection\Db\Detection;
use OCA\IntrusionDetection\Db\DetectionMapper;
use OCA\IntrusionDetection\Definition\ResponseType;
use OCA\IntrusionDetection\Detection\DetectionDraft;
use OCA\IntrusionDetection\Explain\NarrativeBuilder;
use OCA\IntrusionDetection\Guide\SecureAccountGuide;
use OCA\IntrusionDetection\Guide\SecureAccountNotifier;
use OCA\IntrusionDetection\Net\SourceKey;
use OCA\IntrusionDetection\Notification\AdminNotices;
use OCA\IntrusionDetection\Notification\Notifier;
use OCA\IntrusionDetection\Notification\UserAlerts;
use OCA\IntrusionDetection\Response\BanService;
use OCA\IntrusionDetection\Response\FlaggedSources;
use OCA\IntrusionDetection\Response\PasswordChangeFlag;
use OCA\IntrusionDetection\Response\PasswordChangeService;
use OCA\IntrusionDetection\WasThisYou\AnswerException;
use OCA\IntrusionDetection\WasThisYou\AnswerUndo;
use OCP\AppFramework\Http\Attribute\PasswordConfirmationRequired;
use OCP\AppFramework\Http\Attribute\UserRateLimit;
use OCP\Authentication\Token\IToken;
use OCP\IDBConnection;
use OCP\IUser;
use OCP\L10N\IFactory;
use OCP\Log\Audit\CriticalActionPerformedEvent;
use OCP\Server;
use PHPUnit\Framework\Attributes\Group;

/**
 * "I answered by mistake": who may take "No, it was not me" back, for how
 * long, and that only what the answer itself did is undone.
 */
#[Group('DB')]
class AnswerUndoTest extends PersonalApiTestCase {
	private const ADDRESS = '203.0.113.66';

	private IUser $alice;

	protected function setUp(): void {
		parent::setUp();
		$this->alice = $this->user('ids-undo', 'alice@example.com');
		CapturingNotificationApp::$processed = [];
	}

	public function testTakingNoBackUndoesWhatItDidAndAsksAgain(): void {
		$suspicious = $this->token($this->alice, IToken::TEMPORARY_TOKEN, 'The session the event is about');
		$detection = $this->event(['sessionTokenId' => $suspicious['id']]);
		$this->provenSession();
		$this->deny($detection);
		$this->assertNotNull($this->activeBan());
		$this->assertTrue($this->newPasswordRequired());
		$this->assertTrue(Server::get(SecureAccountGuide::class)->isOpen($this->alice->getUID()));

		$undone = $this->controller()->undoDeny($detection->getId())->getData();

		$this->assertSame([
			'The address ' . self::ADDRESS . '/32 is no longer blocked.',
			'Logins from that network no longer need extra confirmation because of your answer.',
			'You do not have to choose a new password.',
			'Your administrators were told that you answered by mistake.',
		], $undone['restored']);
		$this->assertSame([
			'The session that was ended stays ended. Log in there again.',
			'Your remembered devices stay forgotten, so your next logins may need a confirmation again.',
		], $undone['kept']);
		$this->assertNull($this->activeBan());
		$this->assertFalse($this->newPasswordRequired());
		$this->assertNull(Server::get(FlaggedSources::class)->sourceFlag(SourceKey::fromIp(self::ADDRESS)));
		$this->assertFalse($this->tokenExists($suspicious['id']), 'An ended session does not come back');
		$this->assertFalse(Server::get(SecureAccountGuide::class)->isOpen($this->alice->getUID()), 'The checklist it started is closed');

		$this->assertNull($undone['event']['verdict'], 'The question is open again');
		$this->assertTrue($undone['event']['canConfirm']);
		$this->assertNull($undone['event']['undoUntil']);
		$this->assertNull(Server::get(DetectionMapper::class)->findById($detection->getId())->getVerdictAt());
		$this->assertCount(1, $this->notificationsFor($this->alice->getUID(), UserAlerts::SUBJECT), 'With its notification, which also tells the account holder when somebody else took it back');

		$audited = array_map(static fn (CriticalActionPerformedEvent $e): string => vsprintf($e->getLogMessage(), $e->getParameters()), $this->audited);
		$uid = $this->alice->getUID();
		$this->assertContains('Intrusion detection: ' . $uid . ' took the answer "No, it was not me" about detection ' . $detection->getId() . ' (' . SecondFactorFailed::ID . ') back', $audited);
		$this->assertCount(1, preg_grep('/ lifted by ' . preg_quote($uid, '/') . ': answered "No, it was not me" by mistake$/', $audited) ?: []);
		$this->assertContains('Intrusion detection: new password no longer required for ' . $uid . ' (' . $uid . ')', $audited);
	}

	public function testTheAdministratorsAreToldEachTimeAndReadItWithTheAnswer(): void {
		$detection = $this->event();
		$this->provenSession();
		$this->deny($detection);
		$denialId = $this->denials()[0]->getId();
		$this->undo($detection);

		$told = $this->notificationsFor('admin', AdminNotices::SUBJECT_ANSWER_UNDONE);
		$this->assertCount(1, $told);
		$told = Server::get(Notifier::class)->prepare($told[0], 'en');
		$this->assertSame($this->alice->getUID() . ' took the answer "No, it was not me" back', $told->getParsedSubject());
		$this->assertStringContainsString($denialId, $told->getLink());
		$denial = Server::get(DetectionMapper::class)->findById($denialId);
		$this->assertNotNull(UserDeniedFacts::fromArray($denial->getExplanationData()['facts'])->undoneAt);
		$story = implode(' ', Server::get(NarrativeBuilder::class)->build($denial, Server::get(IFactory::class)->get(Application::APP_ID, 'en'))->happened);
		$this->assertStringContainsString('took the answer back as a mistake', $story);
		$this->assertStringNotContainsString('need extra confirmation', $story, 'Not true any more');
	}

	public function testTheSessionTheEventIsAboutCannotUndoWhatThrewItOut(): void {
		$thief = $this->token($this->alice, IToken::TEMPORARY_TOKEN, 'The thief');
		$detection = $this->event(['sessionTokenId' => $thief['id']]);
		// The session survives, as with the response switched off.
		$this->settingsEditor()->setResponses(UserDenied::ID, [ResponseType::Ban, ResponseType::ForcePasswordChange]);
		$this->provenSession();
		$this->deny($detection);

		$this->session->clear();
		$this->session->id = $thief['secret'];
		$this->sessionUser = $this->alice;
		$this->prove();
		$this->assertRefused(AnswerException::SESSION_NOT_ALLOWED, $detection, 'Even when its login proved a second factor');
		$listed = $this->controller()->activity()->getData()['denials'];
		$this->assertFalse($listed[0]['canUndo']);
		$this->assertNotNull($this->activeBan());
		$this->assertTrue($this->newPasswordRequired());
	}

	public function testSessionsThatCannotSayYesCannotUndo(): void {
		$detection = $this->event();
		$this->provenSession();
		$this->deny($detection);

		$this->session->clear();
		$this->startSession($this->alice);
		$this->assertRefused(AnswerException::SESSION_NOT_ALLOWED, $detection, 'A login that proved only the password');
		$this->prove();
		$this->session->set('app_password', 'xxx');
		$this->assertRefused(AnswerException::SESSION_NOT_ALLOWED, $detection, 'An app password');
		$this->assertSame(Detection::VERDICT_DENIED, Server::get(DetectionMapper::class)->findById($detection->getId())->getUserVerdict());
		$this->assertNotNull($this->activeBan());

		$method = new \ReflectionMethod($this->controller(), 'undoDeny');
		$this->assertCount(1, $method->getAttributes(PasswordConfirmationRequired::class));
		$this->assertCount(1, $method->getAttributes(UserRateLimit::class));
	}

	public function testOnlyTheOwnRecentNoCanBeTakenBack(): void {
		$detection = $this->event();
		$bob = $this->user('ids-undo-bob', 'bob@example.com');
		$this->provenSession();
		$this->assertRefused(AnswerException::NOT_DENIED, $detection, 'Not answered');
		$this->deny($detection);
		try {
			$this->answerUndo($this->answers())->undo($bob, $detection->getId());
			$this->fail('Another account\'s answer');
		} catch (AnswerException $e) {
			$this->assertSame(AnswerException::NOT_FOUND, $e->reason);
		}

		$this->setVerdictAt($detection, time() - AnswerUndo::WINDOW - 5);
		$this->assertRefused(AnswerException::UNDO_EXPIRED, $detection);
		$this->assertSame([], $this->controller()->activity()->getData()['denials']);
		$this->assertNotNull($this->activeBan());

		$yes = $this->event();
		$this->controller()->confirm($yes->getId());
		$this->assertRefused(AnswerException::NOT_DENIED, $yes, 'A "Yes" is not taken back');
	}

	public function testABlockThatHasAnotherReasonStays(): void {
		$detection = $this->event();
		$this->provenSession();
		$this->deny($detection);
		// An attack from the address since then finds it blocked already and relies on that.
		$trap = $this->storeDetection(new DetectionDraft(checkId: TrapUrl::ID, source: SourceKey::fromIp(self::ADDRESS)));
		$ban = $this->activeBan();
		$trap->setActionList([['type' => 'ban', 'enforced' => true, 'ref' => ['bans' => [['id' => (string)$ban?->getId()]]]]]);
		Server::get(DetectionMapper::class)->update($trap);

		$undone = $this->undo($detection);

		$this->assertNotNull($this->activeBan());
		$this->assertContains('The address ' . self::ADDRESS . '/32 stays blocked, because there is another reason for it.', $undone['kept']);
		$this->assertContains('Logins from that network still need extra confirmation for a while, because there is another reason for it.', $undone['kept']);
		$this->assertNotNull(Server::get(FlaggedSources::class)->sourceFlag(SourceKey::fromIp(self::ADDRESS)));
	}

	public function testABlockFromBeforeOrChangedByAnAdministratorStays(): void {
		$earlier = Server::get(BanService::class)->ban(SourceKey::fromIp(self::ADDRESS), TrapUrl::ID, null, 3)->ban;
		$detection = $this->event();
		$this->provenSession();
		$this->deny($detection);
		$this->undo($detection);
		$this->assertSame((string)$earlier?->getId(), (string)$this->activeBan()?->getId());
		Server::get(BanService::class)->lift($this->activeBan(), 'admin', 'test');

		$this->deny($detection);
		Server::get(BanService::class)->banManually(self::ADDRESS, 3, 'admin', 'We know this one');
		$this->undo($detection);
		$this->assertSame('We know this one', $this->activeBan()?->getNote());
	}

	public function testABlockTheAnswerOnlyRaisedGoesBackToWhatItWas(): void {
		$detection = $this->event();
		$ban = Server::get(BanService::class)->ban(SourceKey::fromIp(self::ADDRESS), SecondFactorFailed::ID, $detection->getId(), 1)->ban;
		$this->assertNotNull($ban);
		$until = $ban->getExpiresAt();
		$detection->setActionList([['type' => 'ban', 'enforced' => true, 'ref' => ['bans' => [['id' => (string)$ban->getId(), 'level' => 1, 'until' => $until]], 'counts' => ['banned' => 1]]]]);
		Server::get(DetectionMapper::class)->update($detection);
		$this->provenSession();
		$this->deny($detection);
		$this->assertSame(2, $this->activeBan()?->getLevel(), 'The answer raises the block of the event');

		$undone = $this->undo($detection);

		$this->assertSame(1, $this->activeBan()?->getLevel());
		$this->assertSame($until, $this->activeBan()?->getExpiresAt());
		$this->assertContains('The address ' . self::ADDRESS . '/32 stays blocked, because there is another reason for it.', $undone['kept']);
	}

	public function testTwoAnswersAboutOneAddressAreTakenBackOneByOne(): void {
		$first = $this->event();
		$second = $this->event();
		$this->provenSession();
		$this->deny($first);
		$this->deny($second);

		$undone = $this->undo($first);
		$this->assertNotNull($this->activeBan(), 'The other "No" still stands');
		$this->assertContains('You still have to choose a new password, because there is another reason for it.', $undone['kept']);
		$this->assertTrue($this->newPasswordRequired());

		$this->deny($first);
		$this->assertSame(Detection::VERDICT_DENIED, Server::get(DetectionMapper::class)->findById($first->getId())->getUserVerdict(), 'It can be answered again');
		$this->assertCount(3, $this->denials());
	}

	public function testANewPasswordAskedForBeforeIsStillRequired(): void {
		Server::get(PasswordChangeService::class)->require($this->alice->getUID(), '4711');
		$detection = $this->event();
		$this->provenSession();
		$this->deny($detection);
		$this->undo($detection);
		$this->assertTrue($this->newPasswordRequired());

		Server::get(PasswordChangeService::class)->clear($this->alice->getUID(), 'test');
		$this->assertNull(Server::get(PasswordChangeFlag::class)->requiredBy($this->alice->getUID()));
	}

	public function testAChecklistThatWasOpenBeforeStays(): void {
		Server::get(SecureAccountGuide::class)->start($this->alice->getUID(), SecureAccountGuide::REASON_SELF);
		$this->setGuideStarted(time() - 3600);
		$detection = $this->event();
		$this->provenSession();
		$this->deny($detection);
		$this->undo($detection);
		$this->assertTrue(Server::get(SecureAccountGuide::class)->isOpen($this->alice->getUID()));
	}

	public function testThePersonalPageListsTheAnswerWithItsReceiptWhileItCanBeTakenBack(): void {
		$detection = $this->event();
		$this->provenSession();
		$this->assertSame([], $this->controller()->activity()->getData()['denials']);
		$this->deny($detection);
		$activity = $this->controller()->activity()->getData();
		$this->assertSame([$detection->getId()], array_column($activity['denials'], 'id'));
		$this->assertTrue($activity['denials'][0]['canUndo']);
		$this->assertContains('Your administrators were told.', $activity['denials'][0]['receipt']);
		$this->assertEqualsWithDelta(time() + AnswerUndo::WINDOW, $activity['denials'][0]['undoUntil'], 5);
		$this->undo($detection);
		$activity = $this->controller()->activity()->getData();
		$this->assertSame([], $activity['denials']);
		$this->assertSame([$detection->getId()], array_column($activity['questions'], 'id'));
	}

	public function testTheNotificationAfterNoLeadsToTheUndoWhileItIsPossible(): void {
		$detection = $this->event();
		$this->provenSession();
		$this->deny($detection);
		$prepare = fn (): \OCP\Notification\INotification => Server::get(SecureAccountNotifier::class)->prepare(clone $this->notificationsFor($this->alice->getUID(), SecureAccountGuide::NOTIFICATION_SUBJECT)[0], 'en');

		$prepared = $prepare();
		$this->assertStringContainsString('If you answered by mistake, you can take your answer back until', $prepared->getParsedMessage());
		$actions = $prepared->getParsedActions();
		$this->assertSame(['I answered by mistake'], array_map(static fn ($a): string => $a->getParsedLabel(), $actions));
		$this->assertSame('WEB', $actions[0]->getRequestType(), 'The page asks for the password; a tap in the notification alone undoes nothing');

		$this->setVerdictAt($detection, time() - AnswerUndo::WINDOW - 5);
		$this->assertSame([], $prepare()->getParsedActions());
	}

	/**
	 * @param array<string, mixed> $facts
	 */
	private function event(array $facts = []): Detection {
		return $this->storeDetection(new DetectionDraft(
			checkId: SecondFactorFailed::ID,
			source: SourceKey::fromIp(self::ADDRESS),
			uid: $this->alice->getUID(),
			facts: self::factsOf(SecondFactorFailed::ID, $facts),
			merge: DetectionDraft::MERGE_NONE,
			sessionTokenId: $facts['sessionTokenId'] ?? null,
		));
	}

	private function provenSession(): void {
		$this->session->clear();
		$this->startSession($this->alice);
		$this->prove();
	}

	private function prove(): void {
		$this->service()->proved($this->alice->getUID(), IConfirmationMethod::SECOND_FACTOR);
	}

	private function deny(Detection $detection): void {
		$this->assertSame(Detection::VERDICT_DENIED, $this->controller()->deny($detection->getId())->getData()['verdict']);
	}

	/**
	 * @return array{event: array<string, mixed>, restored: list<string>, kept: list<string>}
	 */
	private function undo(Detection $detection): array {
		return $this->controller()->undoDeny($detection->getId())->getData();
	}

	private function assertRefused(string $reason, Detection $detection, string $message = ''): void {
		try {
			$this->controller()->undoDeny($detection->getId());
			$this->fail('It must not be taken back: ' . $message);
		} catch (AnswerException $e) {
			$this->assertSame($reason, $e->reason, $message);
		}
	}

	private function activeBan(): ?Ban {
		return Server::get(BanMapper::class)->findActiveForKeys([SourceKey::fromIp(self::ADDRESS)->ipKey], time())[0] ?? null;
	}

	private function newPasswordRequired(): bool {
		return Server::get(PasswordChangeFlag::class)->isRequired($this->alice->getUID());
	}

	/**
	 * @return list<Detection> newest first
	 */
	private function denials(): array {
		return $this->detectionsOf(UserDenied::ID);
	}

	private function setVerdictAt(Detection $detection, int $at): void {
		$qb = Server::get(IDBConnection::class)->getQueryBuilder();
		$qb->update(DetectionMapper::TABLE)
			->set('verdict_at', $qb->createNamedParameter($at))
			->where($qb->expr()->eq('id', $qb->createNamedParameter($detection->getId())))
			->executeStatement();
	}

	private function setGuideStarted(int $at): void {
		$config = Server::get(\OCP\Config\IUserConfig::class);
		$state = json_decode($config->getValueString($this->alice->getUID(), Application::APP_ID, 'secure_guide', '', true), true);
		$config->setValueString($this->alice->getUID(), Application::APP_ID, 'secure_guide', json_encode(['started' => $at] + $state, JSON_THROW_ON_ERROR), true);
	}
}
