<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\AdminChange;

use OCP\IL10N;

/**
 * A decision on a request for approval was refused, or a change waits for
 * one. Carries a machine-readable reason, so the admin API and occ show the
 * same message.
 */
final class ApprovalException extends \RuntimeException {
	public const NOT_FOUND = 'not_found';
	public const NOT_PENDING = 'not_pending';
	public const EXPIRED = 'expired';
	public const REQUESTER = 'requester';
	public const SUBJECT = 'subject';
	public const NOT_ADMIN = 'not_admin';
	public const SUBJECT_MISSING = 'subject_missing';
	public const GROUP_MISSING = 'group_missing';
	/** The deciding administrator's own login was allowed without a confirmation */
	public const UNCONFIRMED = 'unconfirmed';
	/** A change waits for the approval of a second administrator */
	public const HELD = 'approval_requested';
	/** A change needs the approval of a second administrator, and there is none */
	public const HELD_NO_APPROVER = 'no_approver';
	/** What was approved could not be carried out; the request waits again */
	public const NOT_CARRIED_OUT = 'not_carried_out';
	/** Too many requests are pending, so this one was not stored */
	public const TOO_MANY = 'too_many_requests';
	/** Making an administrator needs a login that proved more than the password, and the deciding one did not */
	public const NOT_PROVEN = 'not_proven';

	/** Someone else changed the deciding administrator's password, email address or second factor lately */
	public const CREDENTIALS_CHANGED = 'credentials_changed';
	/** The deciding administrator's login was approved by the administrator who asks */
	public const LOGIN_APPROVED = 'login_approved';

	/**
	 * @param ?string $approval the request, for the ones that name the way out
	 * @param bool $onlyOcc no other administrator could approve it either
	 */
	public function __construct(
		public readonly string $reason,
		private readonly ?string $approval = null,
		private readonly bool $onlyOcc = false,
	) {
		parent::__construct($reason);
	}

	public function describe(IL10N $l): string {
		return match ($this->reason) {
			self::NOT_FOUND => $l->t('There is no such request.'),
			self::NOT_PENDING => $l->t('This request was already decided.'),
			self::EXPIRED => $l->t('This request has expired.'),
			self::REQUESTER => $l->t('The administrator who asked cannot approve their own request. Another administrator must do it.'),
			self::SUBJECT => $l->t('An account cannot decide on a request about itself.'),
			self::NOT_ADMIN => $l->t('Only another member of the admin group can decide on this request.'),
			self::SUBJECT_MISSING => $l->t('The account no longer exists.'),
			self::GROUP_MISSING => $l->t('The group no longer exists.'),
			self::UNCONFIRMED => $l->t('Your own login was not confirmed, so you cannot approve requests from this session. Log in again and confirm it, or ask another administrator.'),
			self::HELD => $l->t('This change switches off the approval of new administrators or the admin change alerts, so a second administrator must approve it. The other administrators were asked; the change is made once one of them approves.'),
			self::HELD_NO_APPROVER => $l->t('This change switches off the approval of new administrators or the admin change alerts, so a second administrator must approve it, but no other administrator can approve it at the moment. Make the change with occ on the server instead.'),
			self::NOT_CARRIED_OUT => $l->t('The approved change could not be made, so the request still waits. Try again later.'),
			self::TOO_MANY => $l->t('Too many requests are waiting for approval, so this one was not stored. Decide the open requests first.'),
			self::NOT_PROVEN => $l->t('Approving a new administrator needs a login confirmed with more than the password: a second factor, an emailed code or a remembered device. Log in again with one of them, or ask another administrator.'),
			self::CREDENTIALS_CHANGED => implode(' ', [
				$l->t('Someone else changed the password, the email address or the second factor of the approving administrator in the last 7 days. Such an account cannot approve, because the approval may not come from a second person.'),
				$this->wayOut($l),
			]),
			self::LOGIN_APPROVED => implode(' ', [
				$l->t('The administrator who asks approved the login of the approving administrator, so this session cannot approve their request. Log in again and confirm the login yourself, for example with a second factor.'),
				$this->wayOut($l),
			]),
			default => $l->t('The request cannot be decided.'),
		};
	}

	/**
	 * Who can approve instead.
	 */
	private function wayOut(IL10N $l): string {
		$command = 'occ intrusion:approvals:decide ' . ($this->approval ?? '<id>') . ' --approve --as=<uid> --force';
		return $this->onlyOcc
			? $l->t('No other administrator can approve it at the moment. It can be approved on the server with "%s".', [$command])
			: $l->t('Another administrator can approve it, or it can be approved on the server with "%s".', [$command]);
	}
}
