<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Controller;

use OCA\IntrusionDetection\Admin\AccountRestrictions;
use OCA\IntrusionDetection\AdminChange\ActorResolver;
use OCA\IntrusionDetection\ResponseDefinitions;
use OCP\AppFramework\Http;
use OCP\AppFramework\Http\Attribute\ApiRoute;
use OCP\AppFramework\Http\Attribute\OpenAPI;
use OCP\AppFramework\Http\Attribute\PasswordConfirmationRequired;
use OCP\AppFramework\Http\DataResponse;
use OCP\AppFramework\OCS\OCSNotFoundException;
use OCP\IL10N;
use OCP\IRequest;
use OCP\IUserManager;

/**
 * Ends what the app applies to an account, for the lookup on the admin
 * page: a required new password, the extra protection, the result of the
 * breached password check, the remembered devices.
 *
 * @psalm-import-type IntrusionDetectionAccountRestriction from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionError from ResponseDefinitions
 */
#[OpenAPI(scope: OpenAPI::SCOPE_ADMINISTRATION)]
class AccountRestrictionsController extends AdminOCSController {
	public function __construct(
		IRequest $request,
		IL10N $l,
		ActorResolver $actors,
		private readonly AccountRestrictions $restrictions,
		private readonly IUserManager $userManager,
	) {
		parent::__construct($request, $l, $actors);
	}

	/**
	 * End something that applies to an account
	 *
	 * With four-eyes approval, administrators cannot end what holds their own account. Without it, their login must have proved more than the password.
	 *
	 * @param 'password_change'|'protection'|'breached_password'|'remembered_devices' $kind What to end
	 * @param string $uid The account
	 * @return DataResponse<Http::STATUS_OK, array{ended: bool, restrictions: list<IntrusionDetectionAccountRestriction>}, array{}>|DataResponse<Http::STATUS_BAD_REQUEST, IntrusionDetectionError, array{}>
	 * @throws OCSNotFoundException The account does not exist
	 *
	 * 200: Whether it applied until now, and what still applies to the account
	 * 400: It cannot be ended by this administrator
	 */
	#[ApiRoute(verb: 'DELETE', url: '/api/v1/account-restrictions/{kind}', requirements: ['kind' => '(password_change|protection|breached_password|remembered_devices)'])]
	#[PasswordConfirmationRequired]
	public function end(string $kind, string $uid): DataResponse {
		$account = $this->userManager->get($uid)?->getUID();
		if ($account === null || !in_array($kind, AccountRestrictions::KINDS, true)) {
			throw new OCSNotFoundException($this->l->t('The account does not exist any more.'));
		}
		$actor = $this->actor();
		$refusal = $this->restrictions->refusal($account, $kind, $actor);
		if ($refusal !== null) {
			return $this->error(AccountRestrictions::describeRefusal($refusal, $this->l), null, $refusal);
		}
		return new DataResponse([
			'ended' => $this->restrictions->end($account, $kind, $actor) > 0,
			'restrictions' => $this->restrictions->present($account, $actor, $this->l),
		]);
	}
}
