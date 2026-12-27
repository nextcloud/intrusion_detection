<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Controller;

use OCA\IntrusionDetection\AppInfo\Application;
use OCA\IntrusionDetection\Config\AppSettings;
use OCA\IntrusionDetection\Guide\SecureAccountGuide;
use OCA\IntrusionDetection\Guide\SecureAccountOverview;
use OCA\IntrusionDetection\KnownDevice\KnownDevices;
use OCA\IntrusionDetection\Login\CoreSession;
use OCA\IntrusionDetection\LoginHistory\LoginHistoryEntry;
use OCA\IntrusionDetection\Personal\LogOutElsewhere;
use OCA\IntrusionDetection\Personal\PersonalActivity;
use OCA\IntrusionDetection\Personal\PersonalOverview;
use OCA\IntrusionDetection\ResponseDefinitions;
use OCA\IntrusionDetection\Takeover\Db\SecurityChangeMapper;
use OCA\IntrusionDetection\TrustedNetwork\TrustedNetworks;
use OCA\IntrusionDetection\WasThisYou\AnswerException;
use OCA\IntrusionDetection\WasThisYou\AnswerUndo;
use OCA\IntrusionDetection\WasThisYou\PersonalDetections;
use OCA\IntrusionDetection\WasThisYou\WasThisYouService;
use OCP\AppFramework\Http;
use OCP\AppFramework\Http\Attribute\ApiRoute;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\Attribute\OpenAPI;
use OCP\AppFramework\Http\Attribute\PasswordConfirmationRequired;
use OCP\AppFramework\Http\Attribute\UserRateLimit;
use OCP\AppFramework\Http\DataResponse;
use OCP\AppFramework\OCS\OCSNotFoundException;
use OCP\AppFramework\OCSController;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IL10N;
use OCP\IRequest;
use OCP\IUser;
use OCP\IUserSession;

/**
 * The logged-in user's own security events, their answers to
 * "Was this you?" (also the actions of the user notification), their
 * trusted networks, their remembered devices, their recent logins, the
 * overview at the top of their security section, their recent activity
 * and "Log out everywhere else" (concept sections 11.5.1, 11.8 and 15.1).
 *
 * Every endpoint only ever touches the current user's own rows: another
 * account's detection or network answers 404, like a missing one. Writes
 * are CSRF-protected (OCS) and rate limited per user; "Yes, it was me" and
 * taking "No, it was not me" back need a recent password confirmation and
 * are refused from the session the detection is about.
 *
 * @psalm-import-type IntrusionDetectionPersonalDetection from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionAnswerUndone from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionTrustedNetwork from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionError from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionKnownDevice from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionLogin from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionSecurityChange from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionSecureAccount from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionSecureAccountProgress from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionPersonalOverview from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionLoggedOutElsewhere from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionPersonalActivity from ResponseDefinitions
 */
#[OpenAPI(scope: OpenAPI::SCOPE_DEFAULT)]
class PersonalApiController extends OCSController {
	/** The request is not a browser session of the user */
	public const NO_SESSION = 'no_session';

	public function __construct(
		IRequest $request,
		private readonly IUserSession $userSession,
		private readonly PersonalDetections $detections,
		private readonly WasThisYouService $answers,
		private readonly TrustedNetworks $trustedNetworks,
		private readonly IL10N $l,
		private readonly KnownDevices $knownDevices,
		private readonly CoreSession $coreSession,
		private readonly SecureAccountGuide $guide,
		private readonly SecureAccountOverview $overview,
		private readonly SecurityChangeMapper $changes,
		private readonly AppSettings $settings,
		private readonly ITimeFactory $timeFactory,
		private readonly PersonalOverview $personalOverview,
		private readonly LogOutElsewhere $logOutElsewhere,
		private readonly PersonalActivity $activity,
		private readonly AnswerUndo $undo,
	) {
		parent::__construct(Application::APP_ID, $request);
	}

	/**
	 * List the security events of the current user
	 *
	 * @param int<1, 100> $limit at most this many, newest first
	 * @return DataResponse<Http::STATUS_OK, list<IntrusionDetectionPersonalDetection>, array{}>
	 * @throws OCSNotFoundException The security page is switched off
	 *
	 * 200: The events
	 */
	#[NoAdminRequired]
	#[ApiRoute(verb: 'GET', url: '/api/v1/personal/detections')]
	public function detections(int $limit = 50): DataResponse {
		$this->requirePage();
		return new DataResponse($this->detections->forUser($this->user(), $limit));
	}

	/**
	 * Answer "No, it was not me": end the sessions linked to the event, block its address and tell the administrators
	 *
	 * @param string $id the event
	 * @return DataResponse<Http::STATUS_OK, IntrusionDetectionPersonalDetection, array{}>|DataResponse<Http::STATUS_BAD_REQUEST|Http::STATUS_FORBIDDEN|Http::STATUS_NOT_FOUND|Http::STATUS_CONFLICT, IntrusionDetectionError, array{}>
	 *
	 * 200: The answer was taken, with what Nextcloud did in `receipt`; from a session whose login proved only the password, or with an app password, the administrators were told and the event stays open (no verdict, no receipt)
	 * 400: The event does not ask
	 * 403: The answer cannot be given from this session: its login was not confirmed
	 * 404: There is no such event of the current user
	 * 409: The event was answered already
	 */
	#[NoAdminRequired]
	#[UserRateLimit(limit: 20, period: 600)]
	#[ApiRoute(verb: 'POST', url: '/api/v1/personal/detections/{id}/deny', requirements: ['id' => '\d+'])]
	public function deny(string $id): DataResponse {
		$user = $this->user();
		$answered = $this->answers->deny($user, $id);
		$event = $this->detections->present($answered, $user);
		$event['receipt'] = $this->detections->receipt($answered, $user);
		return new DataResponse($event);
	}

	/**
	 * Take "No, it was not me" back: undo what the answer blocked or required, and ask again
	 *
	 * Possible for 15 minutes after an answer that acted. Ended sessions, removed app passwords and forgotten devices do not come back.
	 *
	 * @param string $id the event
	 * @return DataResponse<Http::STATUS_OK, IntrusionDetectionAnswerUndone, array{}>|DataResponse<Http::STATUS_FORBIDDEN|Http::STATUS_NOT_FOUND|Http::STATUS_CONFLICT, IntrusionDetectionError, array{}>
	 *
	 * 200: The answer was taken back; the event is open again
	 * 403: This session may not take an answer back: it is an app password, its login proved no more than the password, or it is the session the event is about
	 * 404: There is no such event of the current user
	 * 409: The event has no "No, it was not me", or the time to take it back is over
	 */
	#[NoAdminRequired]
	#[PasswordConfirmationRequired]
	#[UserRateLimit(limit: 10, period: 600)]
	#[ApiRoute(verb: 'DELETE', url: '/api/v1/personal/detections/{id}/deny', requirements: ['id' => '\d+'])]
	public function undoDeny(string $id): DataResponse {
		$user = $this->user();
		$undone = $this->undo->undo($user, $id);
		return new DataResponse([
			'event' => $this->detections->present($undone->detection, $user),
			'restored' => $undone->restored,
			'kept' => $undone->kept,
		]);
	}

	/**
	 * Answer "Yes, it was me": trust the event's network for a while
	 *
	 * @param string $id the event
	 * @return DataResponse<Http::STATUS_OK, IntrusionDetectionPersonalDetection, array{}>|DataResponse<Http::STATUS_BAD_REQUEST|Http::STATUS_FORBIDDEN|Http::STATUS_NOT_FOUND|Http::STATUS_CONFLICT, IntrusionDetectionError, array{}>
	 *
	 * 200: The answer was taken
	 * 400: The event does not ask
	 * 403: This session may not answer "Yes": it is an app password, its login proved no more than the password, or it is the session the event is about
	 * 404: There is no such event of the current user
	 * 409: The event was answered already
	 */
	#[NoAdminRequired]
	#[PasswordConfirmationRequired]
	#[UserRateLimit(limit: 20, period: 600)]
	#[ApiRoute(verb: 'POST', url: '/api/v1/personal/detections/{id}/confirm', requirements: ['id' => '\d+'])]
	public function confirm(string $id): DataResponse {
		$user = $this->user();
		return new DataResponse($this->detections->present($this->answers->confirm($user, $id), $user));
	}

	/**
	 * List the networks the current user confirmed as their own
	 *
	 * @param int<1, 100> $limit the most networks to return
	 * @return DataResponse<Http::STATUS_OK, list<IntrusionDetectionTrustedNetwork>, array{}>
	 * @throws OCSNotFoundException The security page is switched off
	 *
	 * 200: The trusted networks, newest first
	 */
	#[NoAdminRequired]
	#[ApiRoute(verb: 'GET', url: '/api/v1/personal/trusted-networks')]
	public function trustedNetworks(int $limit = 100): DataResponse {
		$this->requirePage();
		return new DataResponse($this->trustedNetworks->forUser($this->user()->getUID(), max(1, min(100, $limit))));
	}

	/**
	 * Stop trusting one of the current user's networks
	 *
	 * @param string $id the entry
	 * @return DataResponse<Http::STATUS_OK, array{removed: string}, array{}>|DataResponse<Http::STATUS_NOT_FOUND, IntrusionDetectionError, array{}>
	 * @throws OCSNotFoundException The security page is switched off
	 *
	 * 200: Removed
	 * 404: The current user has no such entry
	 */
	#[NoAdminRequired]
	#[UserRateLimit(limit: 20, period: 600)]
	#[ApiRoute(verb: 'DELETE', url: '/api/v1/personal/trusted-networks/{id}', requirements: ['id' => '\d+'])]
	public function removeTrustedNetwork(string $id): DataResponse {
		$this->requirePage();
		$uid = $this->user()->getUID();
		if (!$this->trustedNetworks->remove($uid, $id)) {
			return $this->error($this->l->t('This network is not one of your trusted networks.'), AnswerException::NOT_FOUND, Http::STATUS_NOT_FOUND);
		}
		return new DataResponse(['removed' => $id]);
	}

	/**
	 * List the browsers the current user remembered
	 *
	 * @param int<1, 50> $limit the most devices to return
	 * @return DataResponse<Http::STATUS_OK, list<IntrusionDetectionKnownDevice>, array{}>
	 * @throws OCSNotFoundException The security page is switched off
	 *
	 * 200: The devices, most recently used first; `current` marks the browser of this request
	 */
	#[NoAdminRequired]
	#[ApiRoute(verb: 'GET', url: '/api/v1/personal/known-devices')]
	public function knownDevices(int $limit = 50): DataResponse {
		$this->requirePage();
		return new DataResponse($this->knownDevices->forUser($this->user()->getUID(), $this->l, max(1, min(KnownDevices::MAX_PER_USER, $limit))));
	}

	/**
	 * Forget one of the current user's remembered browsers
	 *
	 * Its logins are asked for a confirmation again where needed.
	 *
	 * @param string $id the device
	 * @return DataResponse<Http::STATUS_OK, array{removed: string}, array{}>|DataResponse<Http::STATUS_NOT_FOUND, IntrusionDetectionError, array{}>
	 * @throws OCSNotFoundException The security page is switched off
	 *
	 * 200: Forgotten
	 * 404: The current user has no such device
	 */
	#[NoAdminRequired]
	#[UserRateLimit(limit: 20, period: 600)]
	#[ApiRoute(verb: 'DELETE', url: '/api/v1/personal/known-devices/{id}', requirements: ['id' => '\d+'])]
	public function removeKnownDevice(string $id): DataResponse {
		$this->requirePage();
		if (!$this->knownDevices->remove($this->user()->getUID(), $id)) {
			return $this->error($this->l->t('This device is not one of your remembered devices.'), AnswerException::NOT_FOUND, Http::STATUS_NOT_FOUND);
		}
		return new DataResponse(['removed' => $id]);
	}

	/**
	 * List the current user's recent logins
	 *
	 * @param int<1, 365> $days how far back, at most as long as the history is kept
	 * @param int<1, 200> $limit the most logins to return
	 * @return DataResponse<Http::STATUS_OK, list<IntrusionDetectionLogin>, array{}>
	 * @throws OCSNotFoundException The security page is switched off
	 *
	 * 200: The logins, newest first; `current` marks the login of this session
	 */
	#[NoAdminRequired]
	#[ApiRoute(verb: 'GET', url: '/api/v1/personal/logins')]
	public function logins(int $days = 30, int $limit = 100): DataResponse {
		$this->requirePage();
		$days = max(1, min($days, $this->settings->retentionDays()));
		$current = $this->coreSession->tokenId();
		[$entries, $habits] = $this->activity->logins($this->user(), $this->timeFactory->getTime() - $days * 86400, max(1, min(200, $limit)));
		$l = $this->l;
		$waitedOutBefore = $this->activity->waitedOutBefore();
		return new DataResponse(array_map(static fn (LoginHistoryEntry $e): array => PersonalActivity::login($e, $current, $waitedOutBefore, $l, $habits->forLogin($e)), $entries));
	}

	/**
	 * Get the recent activity of the current user: the open "Was this you?" questions, and one timeline of logins, security changes, days with failed logins and the other security events
	 *
	 * @param int<1, 365> $days how far back the timeline goes
	 * @param int<1, 100> $limit the most timeline entries
	 * @return DataResponse<Http::STATUS_OK, IntrusionDetectionPersonalActivity, array{}>
	 * @throws OCSNotFoundException The security page is switched off
	 *
	 * 200: The open questions and the timeline, newest first; `hasMore` when older entries exist
	 */
	#[NoAdminRequired]
	#[ApiRoute(verb: 'GET', url: '/api/v1/personal/activity')]
	public function activity(int $days = 30, int $limit = 30): DataResponse {
		$this->requirePage();
		return new DataResponse($this->activity->forUser($this->user(), $this->l, $days, $limit));
	}

	/**
	 * List the recent security changes of the current user: email address, password, second factor and app passwords
	 *
	 * @param int<1, 100> $limit at most this many, newest first
	 * @return DataResponse<Http::STATUS_OK, list<IntrusionDetectionSecurityChange>, array{}>
	 * @throws OCSNotFoundException The security page is switched off
	 *
	 * 200: The changes, as long as they are kept
	 */
	#[NoAdminRequired]
	#[ApiRoute(verb: 'GET', url: '/api/v1/personal/security-changes')]
	public function securityChanges(int $limit = 50): DataResponse {
		$this->requirePage();
		$since = $this->timeFactory->getTime() - $this->settings->retentionDays() * 86400;
		$rows = $this->changes->findRecent($this->user()->getUID(), $since, max(1, min(100, $limit)));
		return new DataResponse(array_map(fn (array $row): array => SecureAccountOverview::change($row, $this->l), $rows));
	}

	/**
	 * Get the "Secure my account" checklist of the current user, with what each step shows
	 *
	 * @return DataResponse<Http::STATUS_OK, IntrusionDetectionSecureAccount, array{}>
	 *
	 * 200: The checklist; `progress.active` is false when none is open
	 */
	#[NoAdminRequired]
	#[ApiRoute(verb: 'GET', url: '/api/v1/personal/secure-account')]
	public function secureAccount(): DataResponse {
		return new DataResponse($this->overview->forUser($this->user(), $this->l));
	}

	/**
	 * Get only the progress through the "Secure my account" checklist of the current user
	 *
	 * For the card on the personal security page, which needs nothing else:
	 * the full checklist also lists every session and share.
	 *
	 * @return DataResponse<Http::STATUS_OK, IntrusionDetectionSecureAccountProgress, array{}>
	 * @throws OCSNotFoundException The security page is switched off
	 *
	 * 200: The progress; `active` is false when no checklist is open
	 */
	#[NoAdminRequired]
	#[ApiRoute(verb: 'GET', url: '/api/v1/personal/secure-account/progress')]
	public function secureAccountProgress(): DataResponse {
		$this->requirePage();
		return new DataResponse($this->guide->progress($this->user()));
	}

	/**
	 * Start the "Secure my account" checklist, or keep the open one
	 *
	 * @return DataResponse<Http::STATUS_OK, IntrusionDetectionSecureAccount, array{}>
	 *
	 * 200: The checklist
	 */
	#[NoAdminRequired]
	#[UserRateLimit(limit: 10, period: 600)]
	#[ApiRoute(verb: 'POST', url: '/api/v1/personal/secure-account')]
	public function startSecureAccount(): DataResponse {
		$user = $this->user();
		if (!$this->guide->isOpen($user->getUID())) {
			$this->guide->start($user->getUID(), SecureAccountGuide::REASON_SELF);
		}
		return new DataResponse($this->overview->forUser($user, $this->l));
	}

	/**
	 * Mark a step of the checklist done that the user checks themselves
	 *
	 * @param string $step sessions, email, shares or files
	 * @return DataResponse<Http::STATUS_OK, IntrusionDetectionSecureAccount, array{}>|DataResponse<Http::STATUS_BAD_REQUEST|Http::STATUS_CONFLICT, IntrusionDetectionError, array{}>
	 *
	 * 200: The step is done
	 * 400: The user cannot mark this step
	 * 409: No checklist is open
	 */
	#[NoAdminRequired]
	#[UserRateLimit(limit: 30, period: 600)]
	#[ApiRoute(verb: 'POST', url: '/api/v1/personal/secure-account/steps/{step}', requirements: ['step' => '[a-z_]{1,32}'])]
	public function completeSecureAccountStep(string $step): DataResponse {
		$user = $this->user();
		if (!in_array($step, SecureAccountGuide::USER_STEPS, true)) {
			return $this->error($this->l->t('This step is done by itself once you have done it.'), 'not_a_user_step', Http::STATUS_BAD_REQUEST);
		}
		if (!$this->guide->markDone($user->getUID(), $step)) {
			return $this->error($this->l->t('There is no open checklist. Start it again to go through it.'), 'not_open', Http::STATUS_CONFLICT);
		}
		return new DataResponse($this->overview->forUser($user, $this->l));
	}

	/**
	 * Close the checklist without finishing it
	 *
	 * @return DataResponse<Http::STATUS_OK, IntrusionDetectionSecureAccount, array{}>
	 *
	 * 200: Closed, or none was open
	 */
	#[NoAdminRequired]
	#[UserRateLimit(limit: 10, period: 600)]
	#[ApiRoute(verb: 'DELETE', url: '/api/v1/personal/secure-account')]
	public function dismissSecureAccount(): DataResponse {
		$user = $this->user();
		$this->guide->dismiss($user->getUID());
		return new DataResponse($this->overview->forUser($user, $this->l));
	}

	/**
	 * The status, failed logins and hints at the top of the current user's security section
	 *
	 * @return DataResponse<Http::STATUS_OK, IntrusionDetectionPersonalOverview, array{}>
	 * @throws OCSNotFoundException The security page is switched off
	 *
	 * 200: The overview
	 */
	#[NoAdminRequired]
	#[ApiRoute(verb: 'GET', url: '/api/v1/personal/overview')]
	public function overview(): DataResponse {
		$this->requirePage();
		return new DataResponse($this->personalOverview->get($this->user(), $this->l));
	}

	/**
	 * Log out everywhere else: end every other browser session of the current user and forget the other remembered browsers
	 *
	 * App passwords and connected devices keep working.
	 *
	 * @return DataResponse<Http::STATUS_OK, IntrusionDetectionLoggedOutElsewhere, array{}>|DataResponse<Http::STATUS_BAD_REQUEST, IntrusionDetectionError, array{}>
	 * @throws OCSNotFoundException The security page is switched off
	 *
	 * 200: Logged out everywhere else
	 * 400: Only a browser session can do this, not an app password
	 */
	#[NoAdminRequired]
	#[PasswordConfirmationRequired]
	#[UserRateLimit(limit: 5, period: 3600)]
	#[ApiRoute(verb: 'POST', url: '/api/v1/personal/log-out-elsewhere')]
	public function logOutElsewhere(): DataResponse {
		$this->requirePage();
		$result = $this->logOutElsewhere->run($this->user());
		if ($result === null) {
			return $this->error($this->l->t('This can only be done from a browser session, not with an app password.'), self::NO_SESSION, Http::STATUS_BAD_REQUEST);
		}
		return new DataResponse($result);
	}

	/**
	 * The endpoints of the security page answer only while the page is
	 * shown. Answers to "Was this you?" stay reachable from notifications.
	 *
	 * @throws OCSNotFoundException
	 */
	private function requirePage(): void {
		if (!$this->settings->personalPageEnabled()) {
			throw new OCSNotFoundException();
		}
	}

	private function user(): IUser {
		$user = $this->userSession->getUser();
		if ($user === null) {
			// The AppFramework lets only logged-in users reach these endpoints.
			throw new \LogicException('Not logged in');
		}
		return $user;
	}

	/**
	 * @template S of Http::STATUS_*
	 * @param S $status
	 * @return DataResponse<S, IntrusionDetectionError, array{}>
	 */
	private function error(string $message, string $reason, int $status): DataResponse {
		return new DataResponse(['message' => $message, 'param' => null, 'reason' => $reason], $status);
	}
}
