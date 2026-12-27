<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Check\Checks\UserDenied;

use OCA\IntrusionDetection\Admin\CheckNames;
use OCA\IntrusionDetection\Check\ICheck;
use OCA\IntrusionDetection\Check\ISelectsResponses;
use OCA\IntrusionDetection\Db\Detection;
use OCA\IntrusionDetection\Definition\Category;
use OCA\IntrusionDetection\Definition\CheckDefinition;
use OCA\IntrusionDetection\Definition\CheckTexts;
use OCA\IntrusionDetection\Definition\CostClass;
use OCA\IntrusionDetection\Definition\DataKind;
use OCA\IntrusionDetection\Definition\Mode;
use OCA\IntrusionDetection\Definition\ResponseType;
use OCA\IntrusionDetection\Definition\Severity;
use OCA\IntrusionDetection\Detection\DetectionDraft;
use OCA\IntrusionDetection\Explain\AdminAdvice;
use OCA\IntrusionDetection\Explain\DateFormatter;
use OCA\IntrusionDetection\Explain\DetectionFacts;
use OCA\IntrusionDetection\Explain\IAdvisesAdmin;
use OCA\IntrusionDetection\Explain\IExplainsDetection;
use OCA\IntrusionDetection\Explain\IExplainsToUser;
use OCA\IntrusionDetection\Explain\TextRenderer;
use OCA\IntrusionDetection\Explain\UserNotice;
use OCA\IntrusionDetection\Response\FlaggedSources;
use OCP\IL10N;

/**
 * A user answered "No, it was not me" about one of their detections
 * (concept section 11.8). The answer acts even in learning mode: it is the
 * account holder's own decision. Raised by the "Was this you?" service.
 */
final class UserDenied implements ICheck, IAdvisesAdmin, IExplainsDetection, IExplainsToUser, ISelectsResponses {
	public const ID = 'user_denied';

	public function __construct(
		private readonly DateFormatter $dates,
		private readonly CheckNames $names,
	) {
	}

	#[\Override]
	public function definition(): CheckDefinition {
		return new CheckDefinition(
			id: self::ID,
			category: Category::Internal,
			defaultMode: Mode::Protect,
			severity: Severity::High,
			params: [],
			responses: [ResponseType::Ban, ResponseType::RevokeToken, ResponseType::KillSession, ResponseType::ForcePasswordChange, ResponseType::NotifyAdmin],
			defaultResponses: [ResponseType::Ban, ResponseType::RevokeToken, ResponseType::KillSession, ResponseType::ForcePasswordChange, ResponseType::NotifyAdmin],
			cost: CostClass::OnLoginOnly,
			stores: [DataKind::Detections, DataKind::Bans, DataKind::Flags],
			texts: static fn (IL10N $l): CheckTexts => new CheckTexts(
				name: $l->t('A user said it was not them'),
				shortName: $l->t('User said "not me"'),
				summary: $l->t('A user answered "No, it was not me" about a security event of their account.'),
				detects: $l->t('Users are asked "Was this you?" about logins and other events that may have been someone else. When they answer no, someone else has used their account or their password.'),
				decides: $l->t('Ends the sessions and app passwords linked to the event, requires a new password when the event involved the password, blocks the address at the second level unless the answer comes from that very address, and marks its network, so that logins from there need extra confirmation for %s. When the answer comes from a session whose login proved no more than the password, or from a Nextcloud app with its app password, it only tells the administrators, and the question stays open until the user answers after a login that proved more.', [TextRenderer::duration(FlaggedSources::DURATION, $l)]),
				wrong: $l->t('A user who does not recognise their own login, for example from a new phone. They lose that session and log in again. For 15 minutes they can take the answer back themselves; after that, lift the block if needed.'),
				data: $l->t('Detections: the account, the event the answer was about and what was done.'),
			),
			internal: true,
			adminAlerts: CheckDefinition::VICTIM_ALERTS,
		);
	}

	/**
	 * A new password only when the password was involved. No block when the
	 * answer comes from the very address of the event: that would lock out
	 * the person who answers. From a session whose login proved no more than
	 * the password, only the administrators are told: whoever has the
	 * password could have answered.
	 */
	#[\Override]
	public function responsesFor(DetectionDraft $draft, array $configured, array $params): array {
		$facts = UserDeniedFacts::fromArray($draft->facts);
		$password = $facts->passwordInvolved;
		$fromSource = $facts->answeredFromSource;
		if ($facts->weakSession) {
			return in_array(ResponseType::NotifyAdmin, $configured, true) ? [ResponseType::NotifyAdmin] : [];
		}
		return array_values(array_filter($configured, static fn (ResponseType $r): bool => match ($r) {
			ResponseType::ForcePasswordChange => $password,
			ResponseType::Ban => !$fromSource,
			default => true,
		}));
	}

	#[\Override]
	public function narrative(Detection $detection, IL10N $l): array {
		$facts = UserDeniedFacts::fromArray(DetectionFacts::of($detection)->facts);
		$sentences = [$l->t('%1$s answered "No, it was not me" about detection %2$s (%3$s, at %4$s).', [
			(string)$detection->getUid(),
			$facts->detection,
			$this->names->name($facts->check, $l),
			$this->dates->dateTime($facts->detectedAt ?? $detection->getCreatedTime()),
		])];
		if ($facts->weakSession) {
			$sentences[] = $l->t('The answer came from a session whose login proved no more than the password, or from a Nextcloud app with its app password, so nothing was ended or blocked, and the question stays open for the user. Check with the user that they answered themselves.');
		}
		if ($facts->undoneAt !== null) {
			$sentences[] = $l->t('At %1$s, %2$s took the answer back as a mistake. What the answer had blocked or required was undone where nothing else asked for it; ended sessions and app passwords stay ended. Check with the user that they did both themselves.', [
				$this->dates->dateTime($facts->undoneAt),
				(string)$detection->getUid(),
			]);
			return $sentences;
		}
		$network = $facts->network ?? '';
		if ($network !== '') {
			$sentences[] = $l->t('Logins from the network %s need extra confirmation for a while.', [$network]);
		}
		return $sentences;
	}
	#[\Override]
	public function adminAdvice(Detection $detection, IL10N $l): string {
		$facts = UserDeniedFacts::fromArray(DetectionFacts::of($detection)->facts);
		if ($facts->undoneAt !== null) {
			return $l->t('Ask %s, for example by phone, whether they gave this answer and took it back themselves.', [AdminAdvice::account($detection, $l)]);
		}
		return $facts->weakSession
			? $l->t('Nothing was ended or blocked. Ask %s, for example by phone, whether they answered themselves, and help them to secure the account.', [AdminAdvice::account($detection, $l)])
			: $l->t('According to %s, someone else used their account. Help them to go through "Secure my account".', [AdminAdvice::account($detection, $l)]);
	}

	#[\Override]
	public function userNotice(Detection $detection, IL10N $l): UserNotice {
		$facts = UserDeniedFacts::fromArray(DetectionFacts::of($detection)->facts);
		$detectedAt = $facts->detectedAt;
		if ($facts->undoneAt !== null) {
			return new UserNotice(
				$l->t('You took "No, it was not me" back'),
				[
					$l->t('You answered "No, it was not me" about an event on your account at %1$s, and took the answer back at %2$s.', [$this->dates->dateTime($detectedAt ?? $detection->getCreatedTime()), $this->dates->dateTime($facts->undoneAt)]),
				],
				[
					$l->t('If you did not do this yourself, change your password and check your devices and sessions in your security settings.'),
				],
			);
		}
		return new UserNotice(
			$l->t('You said it was not you'),
			[
				$l->t('You answered "No, it was not me" about an event on your account at %s.', [$this->dates->dateTime($detectedAt ?? $detection->getCreatedTime())]),
			],
			[
				$l->t('Check your devices and sessions in your security settings, and change your password if you have not been asked to already.'),
			],
		);
	}
}
