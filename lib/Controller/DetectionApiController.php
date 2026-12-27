<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Controller;

use OCA\IntrusionDetection\Admin\DailyStats;
use OCA\IntrusionDetection\Admin\DetectionPresenter;
use OCA\IntrusionDetection\Admin\DetectionReviews;
use OCA\IntrusionDetection\Admin\LookupService;
use OCA\IntrusionDetection\AdminChange\ActorResolver;
use OCA\IntrusionDetection\Db\Detection;
use OCA\IntrusionDetection\Db\DetectionFilter;
use OCA\IntrusionDetection\Db\DetectionMapper;
use OCA\IntrusionDetection\Definition\Severity;
use OCA\IntrusionDetection\Net\SourceKey;
use OCA\IntrusionDetection\ResponseDefinitions;
use OCA\IntrusionDetection\Settings\Admin;
use OCP\AppFramework\Http;
use OCP\AppFramework\Http\Attribute\ApiRoute;
use OCP\AppFramework\Http\Attribute\AuthorizedAdminSetting;
use OCP\AppFramework\Http\Attribute\OpenAPI;
use OCP\AppFramework\Http\Attribute\PasswordConfirmationRequired;
use OCP\AppFramework\Http\DataResponse;
use OCP\AppFramework\OCS\OCSNotFoundException;
use OCP\IL10N;
use OCP\IRequest;

/**
 * The detections on the admin page: the list, one detection explained,
 * the daily counts and the lookup of a reference, an address or an account.
 * Administrators only. The only change made here is the review of a
 * detection, which needs a recent password confirmation and is written to
 * the audit log.
 *
 * @psalm-import-type IntrusionDetectionDetection from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionDetectionList from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionDetectionDetail from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionDailyStats from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionLookup from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionError from ResponseDefinitions
 */
#[OpenAPI(scope: OpenAPI::SCOPE_ADMINISTRATION)]
class DetectionApiController extends AdminOCSController {
	public const MAX_PAGE = 100;
	/** More checks than there are, and few enough for one query */
	public const MAX_CHECKS = 100;

	public function __construct(
		IRequest $request,
		IL10N $l,
		ActorResolver $actors,
		private readonly DetectionMapper $detectionMapper,
		private readonly DetectionPresenter $detections,
		private readonly DailyStats $dailyStats,
		private readonly LookupService $lookupService,
		private readonly DetectionReviews $reviews,
	) {
		parent::__construct($request, $l, $actors);
	}

	/**
	 * List detections, newest first
	 *
	 * @param string $check Only these checks (comma-separated ids)
	 * @param string $severity Only these severities (comma-separated: low, medium, high, critical)
	 * @param string $user Only detections about this account, or naming it as one of several
	 * @param string $address Only detections from this address
	 * @param ''|'enforced'|'observed' $mode Only detections Nextcloud acted on, or only observed ones
	 * @param int<0, max> $since Only detections since this Unix time
	 * @param int<1, 100> $limit At most this many
	 * @param int<0, max> $offset Skip this many
	 * @param string $after Only detections newer than the one with this id, e.g. `latest` of an earlier answer
	 * @param ''|'open'|'reviewed'|'false_alarm' $review Only detections no administrator reviewed yet, or reviewed ones, or false alarms
	 * @return DataResponse<Http::STATUS_OK, IntrusionDetectionDetectionList, array{}>|DataResponse<Http::STATUS_BAD_REQUEST, IntrusionDetectionError, array{}>
	 *
	 * 200: Detections returned
	 * 400: A filter is not valid
	 */
	#[ApiRoute(verb: 'GET', url: '/api/v1/detections')]
	#[AuthorizedAdminSetting(settings: Admin::class)]
	public function detections(
		string $check = '',
		string $severity = '',
		string $user = '',
		string $address = '',
		string $mode = '',
		int $since = 0,
		int $limit = 25,
		int $offset = 0,
		string $after = '',
		string $review = '',
	): DataResponse {
		$checkIds = self::splitList($check);
		if (count($checkIds) > self::MAX_CHECKS) {
			return $this->badFilter('check');
		}
		foreach ($checkIds as $checkId) {
			if (!preg_match('/^[a-z][a-z0-9_]{2,31}$/', $checkId)) {
				return $this->badFilter('check');
			}
		}
		$severities = self::splitList($severity);
		foreach ($severities as $value) {
			if (Severity::tryFrom($value) === null) {
				return $this->badFilter('severity');
			}
		}
		$ip = null;
		if ($address !== '') {
			$source = SourceKey::tryFromIp($address);
			if ($source === null) {
				return $this->badFilter('address');
			}
			$ip = $source->ip;
		}
		if (!in_array($mode, ['', 'enforced', 'observed'], true)) {
			return $this->badFilter('mode');
		}
		if ($since < 0 || $limit < 1 || $limit > self::MAX_PAGE || $offset < 0) {
			return $this->badFilter($since < 0 ? 'since' : ($offset < 0 ? 'offset' : 'limit'));
		}
		if ($after !== '' && !preg_match('/^\d{1,19}$/', $after)) {
			return $this->badFilter('after');
		}
		if (!in_array($review, ['', DetectionFilter::REVIEW_OPEN, Detection::REVIEW_REVIEWED, Detection::REVIEW_FALSE_ALARM], true)) {
			return $this->badFilter('review');
		}
		$user = trim($user);
		$filter = new DetectionFilter(
			checkIds: $checkIds,
			severities: $severities,
			ip: $ip,
			enforced: $mode === '' ? null : $mode === 'enforced',
			since: $since > 0 ? $since : null,
			// One more than asked for tells whether there are more, without counting them all.
			limit: $limit + 1,
			offset: $offset,
			account: $user === '' ? null : $user,
			afterId: $after === '' ? null : $after,
			review: $review === '' ? null : $review,
		);
		// Read before the list: a detection that arrives in between is counted as new, never missed.
		$latest = $this->detectionMapper->lastId();
		$found = $this->detectionMapper->findList($filter);
		return new DataResponse([
			'detections' => $this->detections->rows(array_slice($found, 0, $limit), $this->l),
			'hasMore' => count($found) > $limit,
			'latest' => $latest,
		]);
	}

	/**
	 * Explain one detection
	 *
	 * The detection with its narrative ("Why did this happen?"), the
	 * attempts of its source while they are still kept (one hour), and the
	 * blocks that cover its address now.
	 *
	 * @param string $id The detection id
	 * @return DataResponse<Http::STATUS_OK, IntrusionDetectionDetectionDetail, array{}>
	 * @throws OCSNotFoundException The detection does not exist
	 *
	 * 200: Detection returned
	 */
	#[ApiRoute(verb: 'GET', url: '/api/v1/detections/{id}', requirements: ['id' => '\d+'])]
	#[AuthorizedAdminSetting(settings: Admin::class)]
	public function detection(string $id): DataResponse {
		$detection = $this->found(fn () => $this->detectionMapper->findById($id), $this->l->t('This detection does not exist (any more).'));
		return new DataResponse($this->detections->detail($detection, $this->l));
	}

	/**
	 * Mark a detection as reviewed or as a false alarm, or open it again
	 *
	 * This is a record for the administrators. It lifts no block and does not
	 * change how the checks work.
	 *
	 * @param string $id The detection id
	 * @param string $state "reviewed", "false_alarm", or "open" to take an earlier decision back
	 * @param string $note An optional note, at most 255 characters
	 * @return DataResponse<Http::STATUS_OK, IntrusionDetectionDetection, array{}>|DataResponse<Http::STATUS_BAD_REQUEST, IntrusionDetectionError, array{}>
	 * @throws OCSNotFoundException The detection does not exist
	 *
	 * 200: Decision recorded
	 * 400: The state is not valid, or the note is too long
	 */
	#[ApiRoute(verb: 'PUT', url: '/api/v1/detections/{id}/review', requirements: ['id' => '\d+'])]
	#[PasswordConfirmationRequired]
	public function review(string $id, string $state, string $note = ''): DataResponse {
		if (!in_array($state, [DetectionFilter::REVIEW_OPEN, Detection::REVIEW_REVIEWED, Detection::REVIEW_FALSE_ALARM], true)) {
			return $this->error($this->l->t('Choose "reviewed", "false_alarm" or "open".'), 'state', 'invalid');
		}
		if (mb_strlen(trim($note)) > DetectionReviews::MAX_NOTE) {
			return $this->error($this->l->n('The note can have at most %n character.', 'The note can have at most %n characters.', DetectionReviews::MAX_NOTE), 'note', 'too_long');
		}
		$detection = $this->found(
			fn () => $this->reviews->decide($id, $state === DetectionFilter::REVIEW_OPEN ? null : $state, $note, $this->actor()),
			$this->l->t('This detection does not exist (any more).'),
		);
		return new DataResponse($this->detections->row($detection, $this->l));
	}

	/**
	 * Detections per day, for the overview chart
	 *
	 * @param int<1, 90> $days How many days, ending today
	 * @return DataResponse<Http::STATUS_OK, IntrusionDetectionDailyStats, array{}>
	 *
	 * 200: Counts returned
	 */
	#[ApiRoute(verb: 'GET', url: '/api/v1/stats/daily')]
	#[AuthorizedAdminSetting(settings: Admin::class)]
	public function dailyStats(int $days = 30): DataResponse {
		return new DataResponse($this->dailyStats->days($days));
	}

	/**
	 * Look up a block reference, an address or an account
	 *
	 * A reference (like K7Q2-MPXA, in any case, with or without the dash)
	 * returns its block; an address returns the blocks covering it and its
	 * recent detections; an account returns the recent detections about it or naming
	 * it, such as an attack on several accounts.
	 *
	 * @param string $q What to look up
	 * @return DataResponse<Http::STATUS_OK, IntrusionDetectionLookup, array{}>
	 *
	 * 200: Result returned; kind "none" when nothing matched
	 */
	#[ApiRoute(verb: 'GET', url: '/api/v1/lookup')]
	#[AuthorizedAdminSetting(settings: Admin::class)]
	public function lookup(string $q = ''): DataResponse {
		return new DataResponse($this->lookupService->lookup($q, $this->l, $this->actor()));
	}

	/**
	 * @return list<string>
	 */
	private static function splitList(string $value): array {
		return array_values(array_unique(array_filter(array_map('trim', explode(',', $value)), static fn (string $s): bool => $s !== '')));
	}

	/**
	 * @return DataResponse<Http::STATUS_BAD_REQUEST, IntrusionDetectionError, array{}>
	 */
	private function badFilter(string $param): DataResponse {
		return $this->error($this->l->t('The filter "%s" is not valid.', [$param]), $param, 'invalid_filter');
	}
}
