<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Command;

use OC\Core\Command\Base;
use OCA\IntrusionDetection\Admin\AccountRestrictions;
use OCP\IL10N;
use OCP\IUserManager;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Show what intrusion detection currently applies to one account, and lift
 * it. Each flag lifts one kind of state; without flags the state is shown.
 */
class User extends Base {
	public function __construct(
		private readonly IUserManager $userManager,
		private readonly AccountRestrictions $restrictions,
		private readonly IL10N $l,
	) {
		parent::__construct();
	}

	#[\Override]
	protected function configure(): void {
		parent::configure();
		$this->setName('intrusion:user')
			->setDescription('Show and lift what intrusion detection applies to an account')
			->addArgument('uid', InputArgument::REQUIRED, 'The account')
			->addOption('end-protection', null, InputOption::VALUE_NONE, 'End the extra protection of the account (logins with its password no longer need confirmation)')
			->addOption('reset-breach-check', null, InputOption::VALUE_NONE, 'Forget the result of the breached password check, so the password is checked again at the next login')
			->addOption('clear-forced-change', null, InputOption::VALUE_NONE, 'No longer require a new password at the next login')
			->addOption('forget-devices', null, InputOption::VALUE_NONE, 'Forget the browsers the account remembered, so their logins are confirmed again');
	}

	#[\Override]
	protected function execute(InputInterface $input, OutputInterface $output): int {
		$uid = (string)$input->getArgument('uid');
		if (!$this->userManager->userExists($uid)) {
			$output->writeln('<error>There is no such account.</error>');
			return self::INVALID;
		}

		if ($input->getOption('end-protection')) {
			$output->writeln($this->restrictions->end($uid, AccountRestrictions::PROTECTION, 'occ') > 0
				? 'The protection of ' . $uid . ' has ended.'
				: $uid . ' was not under protection.');
		}

		if ($input->getOption('reset-breach-check')) {
			$this->restrictions->end($uid, AccountRestrictions::BREACHED_PASSWORD, 'occ');
			$output->writeln('The breached password check of ' . $uid . ' was reset; the password is checked at the next login.');
		}

		if ($input->getOption('clear-forced-change')) {
			$output->writeln($this->restrictions->end($uid, AccountRestrictions::PASSWORD_CHANGE, 'occ') > 0
				? $uid . ' no longer needs to choose a new password.'
				: $uid . ' did not need to choose a new password.');
		}

		if ($input->getOption('forget-devices')) {
			$forgotten = $this->restrictions->end($uid, AccountRestrictions::REMEMBERED_DEVICES, 'occ');
			$output->writeln($forgotten === 1 ? '1 remembered device of ' . $uid . ' was forgotten.' : $forgotten . ' remembered devices of ' . $uid . ' were forgotten.');
		}

		$applies = $this->restrictions->state($uid, $this->l);
		$protection = $applies['protection'];
		$checkedAt = $applies['breachCheckedAt'];
		$passwordRequired = $applies['passwordRequiredSince'];
		$state = [
			'uid' => $uid,
			'protected_until' => $protection === null ? null : date('c', $protection['expires_at']),
			'protection_reason' => $protection['reason'] ?? null,
			'protection_detection' => $protection['detection_id'] ?? null,
			'breach_checked_at' => $checkedAt === null ? null : date('c', $checkedAt),
			'breached' => $applies['breached'],
			'new_password_required_since' => $passwordRequired === null ? null : date('c', $passwordRequired),
			'known_devices' => $applies['devices'],
		];
		if ($input->getOption('output') !== self::OUTPUT_FORMAT_PLAIN) {
			$this->writeArrayInOutputFormat($input, $output, $state);
			return self::SUCCESS;
		}
		$output->writeln($protection === null
			? 'Protection: none.'
			: sprintf('Protection: until %s, because the account is under attack (detection %s). End it with --end-protection.', $state['protected_until'], (string)($state['protection_detection'] ?? '-')));
		$output->writeln(match (true) {
			$state['breach_checked_at'] === null => 'Breached password check: the current password was not checked yet.',
			$state['breached'] => sprintf('Breached password check: the current password was found on the list (checked %s). Reset with --reset-breach-check.', $state['breach_checked_at']),
			default => sprintf('Breached password check: the current password was not found on the list (checked %s).', $state['breach_checked_at']),
		});
		$output->writeln($passwordRequired === null
			? 'New password: not required.'
			: sprintf('New password: required at the next login (since %s). Lift it with --clear-forced-change.', (string)$state['new_password_required_since']));
		$output->writeln(sprintf('Remembered devices: %d.%s', $state['known_devices'], $state['known_devices'] > 0 ? ' Forget them with --forget-devices.' : ''));
		return self::SUCCESS;
	}
}
