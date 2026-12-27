<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\WasThisYou;

use OCA\IntrusionDetection\Audit\AuditLogger;
use OCA\IntrusionDetection\Check\Checks\UserDenied\UserDenied;
use OCA\IntrusionDetection\Check\Checks\UserDenied\UserDeniedFacts;
use OCA\IntrusionDetection\Db\Ban;
use OCA\IntrusionDetection\Db\BanMapper;
use OCA\IntrusionDetection\Db\Detection;
use OCA\IntrusionDetection\Db\DetectionMapper;
use OCA\IntrusionDetection\Definition\ResponseType;
use OCA\IntrusionDetection\Explain\DetectionFacts;
use OCA\IntrusionDetection\Guide\SecureAccountGuide;
use OCA\IntrusionDetection\Notification\AdminNotices;
use OCA\IntrusionDetection\Notification\UserAlerts;
use OCA\IntrusionDetection\Notification\UserMessages;
use OCA\IntrusionDetection\Response\BanService;
use OCA\IntrusionDetection\Response\FlaggedSources;
use OCA\IntrusionDetection\Response\PasswordChangeService;
use OCP\AppFramework\Db\DoesNotExistException;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IL10N;
use OCP\IUser;

/**
 * "I answered by mistake": takes a "No, it was not me" back for WINDOW
 * seconds after it was given.
 *
 * "No" acts at once, so that a victim loses no time. Taking it back opens
 * a door again, so it needs what "Yes, it was me" needs
 * ({@see WasThisYouService::maySessionVouch()}): a browser session whose
 * login proved more than the password, and not the session the detection is
 * about; the controller asks for the password first. A thief in the
 * attacked session cannot undo what threw them out.
 *
 * Only what this very answer did is undone: the block it created or raised,
 * unless it was changed or used by another detection since; the mark on the
 * network, unless something else was detected from there since; and the
 * required new password, unless there is another reason for it. Ended
 * sessions, removed app passwords and forgotten devices cannot come back,
 * and the user is told so.
 *
 * The question is open again afterwards, with its notification, which also
 * tells the account holder when somebody else took the answer back. The
 * administrators are told, and it is in the audit log.
 */
class AnswerUndo {
	/** How long "No, it was not me" can be taken back */
	public const WINDOW = 900;
	/** Detections looked at for another reason to keep a block or a mark */
	private const MAX_OTHERS = 100;
	/** The note of a block that is lifted or set back */
	private const NOTE = 'answered "No, it was not me" by mistake';

	public function __construct(
		private readonly DetectionMapper $detections,
		private readonly WasThisYouService $answers,
		private readonly BanMapper $banMapper,
		private readonly BanService $bans,
		private readonly FlaggedSources $flags,
		private readonly PasswordChangeService $passwords,
		private readonly SecureAccountGuide $guide,
		private readonly AdminNotices $adminNotices,
		private readonly UserAlerts $userAlerts,
		private readonly UserMessages $messages,
		private readonly AuditLogger $audit,
		private readonly ITimeFactory $timeFactory,
	) {
	}

	/**
	 * Until when a "No, it was not me" can be taken back, or null when it
	 * cannot (any more).
	 */
	public static function until(Detection $detection, int $now): ?int {
		$until = ($detection->getVerdictAt() ?? 0) + self::WINDOW;
		return $detection->getUserVerdict() === Detection::VERDICT_DENIED && $until > $now ? $until : null;
	}

	/**
	 * @throws AnswerException
	 */
	public function undo(IUser $user, string $detectionId): AnswerUndone {
		$uid = $user->getUID();
		$now = $this->timeFactory->getTime();
		$detection = $this->ownDenied($uid, $detectionId, $now);
		if (!$this->answers->maySessionVouch($detection)) {
			throw new AnswerException(AnswerException::SESSION_NOT_ALLOWED, undo: true);
		}
		$denial = $this->answers->denialOf($detection);
		$answeredAt = $detection->getVerdictAt() ?? $now;
		if (!$this->detections->clearVerdict($detectionId, $uid, Detection::VERDICT_DENIED, $now - self::WINDOW)) {
			throw new AnswerException(AnswerException::NOT_DENIED);
		}
		$detection->setUserVerdict(null);
		$detection->setVerdictAt(null);
		$detection->resetUpdatedFields();

		$l = $this->messages->l10nFor($user);
		$restored = [];
		$kept = [];
		if ($denial !== null) {
			$this->markUndone($denial, $now);
			if ($denial->isEnforced()) {
				$others = $this->othersSince($denial, $detection, $now);
				$this->liftBlocks($denial, $others, $uid, $now, $l, $restored, $kept);
				$this->unmarkNetwork($denial, $others, $l, $restored, $kept);
				$this->clearPassword($denial, $uid, $l, $restored, $kept);
				$this->listEnded($denial, $l, $kept);
			}
		}
		$kept[] = $l->t('Your remembered devices stay forgotten, so your next logins may need a confirmation again.');
		$this->guide->withdraw($uid, $detectionId, $answeredAt);
		$this->audit->log('%s took the answer "No, it was not me" about detection %s (%s) back', ['uid' => $uid, 'detection' => $detectionId, 'check' => $detection->getCheckId()]);
		if ($denial !== null && $this->adminNotices->answerUndone($uid, (string)$denial->getId(), UserDenied::ID) > 0) {
			$restored[] = $l->t('Your administrators were told that you answered by mistake.');
		}
		$this->userAlerts->askAgain($detection, $uid);
		return new AnswerUndone($detection, $restored, $kept);
	}

	/**
	 * @throws AnswerException
	 */
	private function ownDenied(string $uid, string $detectionId, int $now): Detection {
		try {
			$detection = $this->detections->findById($detectionId);
		} catch (DoesNotExistException) {
			throw new AnswerException(AnswerException::NOT_FOUND);
		}
		if ($detection->getUid() !== $uid) {
			// Other accounts' detections are indistinguishable from missing ones.
			throw new AnswerException(AnswerException::NOT_FOUND);
		}
		if ($detection->getUserVerdict() !== Detection::VERDICT_DENIED) {
			throw new AnswerException(AnswerException::NOT_DENIED);
		}
		if (self::until($detection, $now) === null) {
			throw new AnswerException(AnswerException::UNDO_EXPIRED);
		}
		return $detection;
	}

	/**
	 * Kept with the answer's own detection, so that the administrators read
	 * both together.
	 */
	private function markUndone(Detection $denial, int $now): void {
		$data = $denial->getExplanationData();
		$data['facts'] = ['undoneAt' => $now] + (is_array($data['facts'] ?? null) ? $data['facts'] : []);
		$denial->setExplanationData($data);
		$this->detections->update($denial);
	}

	/**
	 * What else acted on something from the same network since the answer.
	 * Answers that were taken back themselves do not count.
	 *
	 * @return list<Detection>
	 */
	private function othersSince(Detection $denial, Detection $answered, int $now): array {
		$netKey = $denial->getNetKey();
		if ($netKey === null) {
			return [];
		}
		$found = $this->detections->findForIncident(null, null, $netKey, $denial->getCreatedTime(), $now, self::MAX_OTHERS);
		return array_values(array_filter($found, static fn (Detection $other): bool => $other->isEnforced()
			&& !in_array((string)$other->getId(), [(string)$denial->getId(), (string)$answered->getId()], true)
			&& ($other->getCheckId() !== UserDenied::ID || UserDeniedFacts::fromArray(DetectionFacts::of($other)->facts)->undoneAt === null)));
	}

	/**
	 * @param list<Detection> $others
	 * @param list<string> $restored
	 * @param list<string> $kept
	 */
	private function liftBlocks(Detection $denial, array $others, string $uid, int $now, IL10N $l, array &$restored, array &$kept): void {
		$neededBy = [];
		foreach ($others as $other) {
			foreach (self::blocksOf($other) as $id => $block) {
				$neededBy[$id] = true;
			}
		}
		foreach (self::blocksOf($denial) as $id => $block) {
			try {
				$ban = $this->banMapper->findById((string)$id);
			} catch (DoesNotExistException) {
				continue;
			}
			if (!$ban->isActive($now)) {
				continue;
			}
			$unchanged = !isset($neededBy[$id]) && self::isUnchanged($ban, $block);
			if (!$unchanged || $ban->getDetectionId() !== (string)$denial->getId()) {
				if ($unchanged) {
					$this->lowerBlock($ban, $denial, $uid);
				}
				$kept[] = $l->t('The address %s stays blocked, because there is another reason for it.', [$ban->getCidr()]);
				continue;
			}
			$this->bans->lift($ban, $uid, self::NOTE, keepFlag: true);
			$restored[] = $l->t('The address %s is no longer blocked.', [$ban->getCidr()]);
		}
	}

	/**
	 * A block that was there before the answer stays. When the answer raised
	 * it, it goes back to what the detection that created it asked for.
	 */
	private function lowerBlock(Ban $ban, Detection $denial, string $uid): void {
		if ((self::done($denial, ResponseType::Ban)['counts']['banned'] ?? 0) === 0 || $ban->getDetectionId() === null) {
			// The answer found it as it is.
			return;
		}
		try {
			$before = self::blocksOf($this->detections->findById($ban->getDetectionId()))[(string)$ban->getId()] ?? [];
		} catch (DoesNotExistException) {
			return;
		}
		if (is_int($before['level'] ?? null) && is_int($before['until'] ?? null) && $before['level'] < $ban->getLevel()) {
			$this->bans->lower($ban, $before['level'], $before['until'], $uid, self::NOTE);
		}
	}

	/**
	 * Whether nobody raised, extended or annotated the block since the answer.
	 *
	 * @param array<array-key, mixed> $block as the answer recorded it
	 */
	private static function isUnchanged(Ban $ban, array $block): bool {
		return $ban->getLevel() === ($block['level'] ?? null)
			&& $ban->getExpiresAt() === ($block['until'] ?? null)
			&& $ban->getNote() === null;
	}

	/**
	 * @param list<Detection> $others
	 * @param list<string> $restored
	 * @param list<string> $kept
	 */
	private function unmarkNetwork(Detection $denial, array $others, IL10N $l, array &$restored, array &$kept): void {
		$source = (UserDeniedFacts::fromArray(DetectionFacts::of($denial)->facts)->network ?? '') === '' ? null : Questions::answerSource($denial);
		if ($source === null) {
			return;
		}
		if ($others === [] && $this->flags->unflagNetworkOf($source, FlaggedSources::REASON_USER_DENIED, (string)$denial->getId())) {
			$restored[] = $l->t('Logins from that network no longer need extra confirmation because of your answer.');
		} elseif ($this->flags->sourceFlag($source) !== null) {
			$kept[] = $l->t('Logins from that network still need extra confirmation for a while, because there is another reason for it.');
		}
	}

	/**
	 * @param list<string> $restored
	 * @param list<string> $kept
	 */
	private function clearPassword(Detection $denial, string $uid, IL10N $l, array &$restored, array &$kept): void {
		$ref = self::done($denial, ResponseType::ForcePasswordChange);
		if ($ref === null) {
			return;
		}
		if (($ref['state'] ?? null) === PasswordChangeService::STATE_EXTERNAL) {
			$kept[] = $l->t('Your administrators were asked to reset your password. Tell them if it is not needed.');
		} elseif ($this->passwords->clearFor($uid, (string)$denial->getId(), $uid)) {
			$restored[] = $l->t('You do not have to choose a new password.');
		} elseif ($this->passwords->isRequired($uid)) {
			$kept[] = $l->t('You still have to choose a new password, because there is another reason for it.');
		}
	}

	/**
	 * @param list<string> $kept
	 */
	private function listEnded(Detection $denial, IL10N $l, array &$kept): void {
		$killed = self::done($denial, ResponseType::KillSession);
		$revoked = self::done($denial, ResponseType::RevokeToken);
		if ($killed !== null || ($revoked['session'] ?? false) === true) {
			$kept[] = $l->t('The session that was ended stays ended. Log in there again.');
		}
		if ((array)($killed['tokens'] ?? []) !== [] || ($revoked !== null && ($revoked['session'] ?? false) !== true)) {
			$kept[] = $l->t('App passwords that were removed cannot be restored. Connect those apps and devices again.');
		}
	}

	/**
	 * What a detection recorded about a response it carried out, or null
	 * when it did not.
	 *
	 * @return ?array<array-key, mixed>
	 */
	private static function done(Detection $detection, ResponseType $type): ?array {
		foreach ($detection->getActionList() as $action) {
			if (($action['type'] ?? null) === $type->value && ($action['enforced'] ?? false) === true) {
				return is_array($action['ref'] ?? null) ? $action['ref'] : [];
			}
		}
		return null;
	}

	/**
	 * The blocks a detection created or relied on, by id.
	 *
	 * @return array<array-key, array<array-key, mixed>>
	 */
	private static function blocksOf(Detection $detection): array {
		$blocks = [];
		foreach ((array)(self::done($detection, ResponseType::Ban)['bans'] ?? []) as $block) {
			if (is_array($block) && isset($block['id'])) {
				$blocks[(string)$block['id']] = $block;
			}
		}
		return $blocks;
	}
}
