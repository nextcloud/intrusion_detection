<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\AdminChange;

use OCA\IntrusionDetection\Confirm\SessionConfirmation;
use OCA\IntrusionDetection\Db\Approval;
use OCA\IntrusionDetection\Db\ApprovalMapper;
use OCA\IntrusionDetection\Takeover\SecurityChangeLog;
use OCP\AppFramework\Db\DoesNotExistException;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IUser;

/**
 * Whether an administrator who approves a request really is a second
 * person. An administrator can take over the account of another one: set a
 * new password, change the email address or turn the second factor off,
 * and approve the login that follows. So an account does not approve
 *
 * - for {@see self::WINDOW} after someone else changed its password, email
 *   address or second factor on the web or through the API; for a waiting
 *   login only when the account that logs in did, as nobody else gains
 *   from it. Changes with occ and resets by email do not count: whoever
 *   runs occ controls the server, and a reset proves access to the mailbox;
 * - from a session whose own login the administrator who asks had approved.
 *
 * Rejecting is always possible. On the server, `occ
 * intrusion:approvals:decide --approve --force` skips both.
 */
class ApproverIndependence {
	/** Seconds after a change by someone else in which the account does not approve; as long as a request waits */
	public const WINDOW = 604800;

	public function __construct(
		private readonly SecurityChangeLog $changes,
		private readonly ApprovalMapper $approvals,
		private readonly SessionConfirmation $session,
		private readonly Approvers $approvers,
		private readonly ITimeFactory $timeFactory,
	) {
	}

	/**
	 * Why the account does not approve this request now, or null.
	 *
	 * @param bool $inSession the account approves from its current session, not named with occ --as
	 * @return ApprovalException::CREDENTIALS_CHANGED|ApprovalException::LOGIN_APPROVED|null
	 */
	public function doubt(Approval $approval, string $decider, bool $inSession): ?string {
		if ($this->changedByOthers($approval, [$decider]) !== []) {
			return ApprovalException::CREDENTIALS_CHANGED;
		}
		if ($inSession && $this->letInBy($decider, $approval->getRequestedBy())) {
			return ApprovalException::LOGIN_APPROVED;
		}
		return null;
	}

	/**
	 * Whether another administrator than this one could approve the request
	 * now, as far as their accounts are concerned.
	 */
	public function othersCanApprove(Approval $approval, ?string $except = null): bool {
		$others = array_map(static fn (IUser $u): string => $u->getUID(), $this->approvers->except(array_values(array_filter([$approval->getRequestedBy(), $approval->getSubjectUid(), $except], static fn (?string $uid): bool => $uid !== null))));
		return $others !== [] && array_diff($others, $this->changedByOthers($approval, $others)) !== [];
	}

	/**
	 * @param list<string> $uids
	 * @return list<string> those of them whose credentials someone else changed
	 */
	private function changedByOthers(Approval $approval, array $uids): array {
		return $this->changes->credentialsChangedByOthers(
			$uids,
			$this->timeFactory->getTime() - self::WINDOW,
			$approval->getKind() === Approval::KIND_LOGIN ? $approval->getRequestedBy() : null,
		);
	}

	/**
	 * Whether the current login of the account was confirmed by the approval
	 * of the administrator who asks now. A session confirmed before the app
	 * kept which request that was counts when that administrator approved any
	 * login of the account.
	 */
	private function letInBy(string $uid, string $requester): bool {
		$login = $this->session->loginApproval($uid);
		if ($login === null) {
			return false;
		}
		if ($login === '') {
			return $this->approvals->hasApprovedLogin($uid, $requester);
		}
		try {
			return $this->approvals->findById($login)->getDecidedBy() === $requester;
		} catch (DoesNotExistException) {
			return false;
		}
	}
}
