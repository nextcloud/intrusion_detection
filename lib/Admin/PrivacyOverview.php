<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Admin;

use OCA\IntrusionDetection\AdminChange\ApprovalService;
use OCA\IntrusionDetection\Blocklist\BlocklistSource;
use OCA\IntrusionDetection\Blocklist\Db\BlocklistStatMapper;
use OCA\IntrusionDetection\Blocklist\SourceRepository;
use OCA\IntrusionDetection\Check\CheckRegistry;
use OCA\IntrusionDetection\Config\CheckSettings;
use OCA\IntrusionDetection\Confirm\UntrustedSecondFactors;
use OCA\IntrusionDetection\Definition\DataKind;
use OCA\IntrusionDetection\Detection\AttemptRecorder;
use OCA\IntrusionDetection\Detection\DetectionTotals;
use OCA\IntrusionDetection\Explain\TextRenderer;
use OCA\IntrusionDetection\KnownDevice\KnownDevices;
use OCA\IntrusionDetection\Personal\FailedLoginStats;
use OCA\IntrusionDetection\Response\FlaggedSources;
use OCA\IntrusionDetection\Response\ResetMailSuppressor;
use OCA\IntrusionDetection\ResponseDefinitions;
use OCA\IntrusionDetection\Takeover\LockLinks;
use OCA\IntrusionDetection\TrustedNetwork\TrustedNetworks;
use OCP\IL10N;

/**
 * The "Data and privacy" tab: every kind of data the installed checks store
 * (what, why, how long, where), what leaves the server, and the note on the
 * GDPR. The kinds come from the checks' `stores`, so a check added later
 * shows its data here without changes to this class.
 *
 * Retention texts may contain `{setting}` placeholders, which the page fills
 * in live while the retention settings are edited.
 *
 * @psalm-import-type IntrusionDetectionPrivacy from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionStoredData from ResponseDefinitions
 * @psalm-import-type IntrusionDetectionOutgoingData from ResponseDefinitions
 */
class PrivacyOverview {
	/** Data the app keeps for features rather than for one check, always listed */
	public const FEATURE_DATA = [DataKind::LoginHistory, DataKind::KnownDevices, DataKind::TrustedNetworks, DataKind::UnconfirmedSessions, DataKind::FailedLoginDays, DataKind::AccountState];

	public function __construct(
		private readonly CheckRegistry $registry,
		private readonly CheckSettings $settings,
		private readonly SourceRepository $sources,
	) {
	}

	/**
	 * @return IntrusionDetectionPrivacy
	 */
	public function get(IL10N $l): array {
		return [
			'stored' => $this->stored($l),
			'outgoing' => $this->outgoing($l),
			'gdpr' => [
				$l->t('IP addresses and account names are personal data under the GDPR. Processing them to protect your server is usually a legitimate interest (Article 6(1)(f)), but you should document this decision in your records of processing activities and mention it in your privacy notice.'),
				$l->t('Everything listed here stays in your database or memory cache and is deleted automatically after the time shown. Passwords are never stored; fingerprints of them cannot be turned back into a password and are useless without the secret in config.php.'),
				$l->t('With the Auditing app, the actions of intrusion detection and of administrators on this page are also written to the audit log, with addresses and accounts, and kept as long as that log is kept.'),
				$l->t('Users can take a copy of their own logins, devices, trusted networks, security changes and security events with the User migration app.'),
			],
		];
	}

	/**
	 * @return list<IntrusionDetectionStoredData>
	 */
	public function stored(IL10N $l): array {
		/** @var array<string, list<string>> $users check names by data kind */
		$users = [];
		foreach ($this->registry->all() as $check) {
			foreach ($check->stores as $kind) {
				$users[$kind->value][] = $check->texts($l)->name;
			}
		}
		$rows = [];
		foreach (DataKind::cases() as $kind) {
			if (!isset($users[$kind->value]) && !in_array($kind, self::FEATURE_DATA, true)) {
				continue;
			}
			$rows[] = array_merge(['id' => $kind->value], $this->describe($kind, $l), ['checks' => array_values(array_unique($users[$kind->value] ?? []))]);
		}
		$rows[] = [
			'id' => 'alert_counters',
			'name' => $l->t('Notification counters'),
			'what' => $l->t('The check, the address or account an alert was about, and how often it fired within the hour.'),
			'why' => $l->t('So that an attack turns into one notification with a counter rather than thousands.'),
			'retention' => $l->t('30 days'),
			'where' => 'ids_alerts',
			'protection' => $l->t('Addresses and accounts in clear. Never shown.'),
			'checks' => [],
		];
		$rows[] = [
			'id' => 'detection_totals',
			'name' => $l->t('Detection totals'),
			'what' => $l->t('Per hour, check and severity: how many detections there were, and whether Nextcloud only observed them. No address and no account.'),
			'why' => $l->t('For the statistics, the digest and the metrics, which count further back than detections are kept.'),
			'retention' => $l->n('Hours for %n day, then one running total per check', 'Hours for %n days, then one running total per check', DetectionTotals::ROLLUP_DAYS),
			'where' => 'ids_detection_hourly',
			'protection' => $l->t('Counts only, no personal data.'),
			'checks' => [],
		];
		$rows[] = [
			'id' => 'internal_state',
			'name' => $l->t('Internal state'),
			'what' => $l->t('The version of the cached address checks, when the firewall export was last written and what it changed, and the addresses of your web servers with when each was last seen.'),
			'why' => $l->t('So that every web server knows when its cached address checks are out of date, the export is only written again when something changed, and background jobs never block your own servers.'),
			'retention' => $l->t('As long as the app is installed'),
			'where' => 'ids_state',
			'protection' => $l->t('No personal data.'),
			'checks' => [],
		];
		return $rows;
	}

	/**
	 * @return array{name: string, what: string, why: string, retention: string, where: string, protection: string}
	 */
	private function describe(DataKind $kind, IL10N $l): array {
		return match ($kind) {
			DataKind::FailedAttempts => [
				'name' => $l->t('Failed logins and share accesses'),
				'what' => $l->t('The address, a fingerprint of the account name and of the password, the account if it exists, and the time.'),
				'why' => $l->t('To recognise attacks: many failures from one address, one password tried against many accounts, one account attacked from many places.'),
				'retention' => $l->n('%n hour', '%n hours', intdiv(AttemptRecorder::RETENTION, 3600)),
				'where' => 'ids_attempts',
				'protection' => $l->t('Names, reset inputs, share tokens and passwords only as fingerprints keyed with the secret in config.php; addresses in clear. Not shown on any page.'),
			],
			DataKind::SuccessfulLogins => [
				'name' => $l->t('Successful logins'),
				'what' => $l->t('The address, the account and the hour.'),
				'why' => $l->t('So that an address many people log in from, such as an office network, is never blocked.'),
				'retention' => $l->t('24 hours'),
				'where' => 'ids_logins',
				'protection' => $l->t('Addresses and accounts in clear. Not shown on any page.'),
			],
			DataKind::Detections => [
				'name' => $l->t('Detections'),
				'what' => $l->t('The check, the address, the account concerned, the measured values, what was done, and the time. Next to each detection, the accounts it names. When an administrator reviewed it: the decision, the note, who made it and when.'),
				'why' => $l->t('To explain every decision on this page and in notifications, and to find repeated attacks. The accounts are listed so that deleting an account removes it from every detection.'),
				'retention' => $l->t('{retention_detections_days} days'),
				'where' => 'ids_detections, ids_detection_accounts',
				'protection' => $l->t('Addresses, accounts and measured values in clear. Administrators see them on this page, in occ, in incident reports and in alert emails; with the Auditing app, every new detection is also an audit log line with its address and account.'),
			],
			DataKind::Bans => [
				'name' => $l->t('Blocks'),
				'what' => $l->t('The address or network, the reference, the level, and who lifted it and why.'),
				'why' => $l->t('To refuse blocked addresses, and to block an address longer when it comes back.'),
				'retention' => $l->t('While active, then {ban_history_days} days, but at least 30 days'),
				'where' => 'ids_bans',
				'protection' => $l->t('Addresses in clear. Administrators see them; the firewall export writes them to its folder, readable only by the web server\'s user and group. Who created or lifted a block is kept when that account is deleted.'),
			],
			DataKind::Flags => [
				'name' => $l->t('Marked addresses and accounts'),
				'what' => $l->t('Addresses after an attack, accounts under attack, fingerprints of passwords that were tried against many accounts, the name of an attack tool an address used for a failed login, and addresses that opened a federated share of this server.'),
				'why' => $l->t('So that a successful login after an attack needs extra confirmation, for the address risk score, and so that a server your users share files with is never blocked for opening shares that were deleted here.'),
				'retention' => $l->t('%1$s; password fingerprints %2$s; attack tools %3$s', [
					TextRenderer::duration(FlaggedSources::DURATION, $l),
					TextRenderer::duration(min(FlaggedSources::DURATION, FlaggedSources::PASSWORD_FLAG_MAX_DURATION), $l),
					TextRenderer::duration(FlaggedSources::ATTACK_TOOL_DURATION, $l),
				]),
				'where' => 'ids_flags, ids_protected_accounts',
				'protection' => $l->t('Addresses in clear, passwords only as keyed fingerprints. Not shown on any page.'),
			],
			DataKind::LoginHistory => [
				'name' => $l->t('Login history'),
				'what' => $l->t('Per successful login: the account, the time, the address and its network, the browser or app (at most 200 characters), how the account logged in, and how the login was confirmed.'),
				'why' => $l->t('So that users can see their recent logins, and so that an incident can be reconstructed. Apps that log in with every request are recorded once a day, and again when they log in from another network.'),
				'retention' => $l->t('{retention_detections_days} days'),
				'where' => 'ids_login_history',
				'protection' => $l->t('Addresses and browser names in clear. Users see their own on their security page; administrators in incident reports.'),
			],
			DataKind::SecurityChanges => [
				'name' => $l->t('Security changes'),
				'what' => $l->t('The kind of change to an account (email address, password, second factor, app passwords), who made it, the session, the address and the time. Email addresses only masked; the full previous address encrypted for one day.'),
				'why' => $l->t('To recognise an account takeover, where an attacker changes the email address or password one after the other, to reach the previous address with the lock link, and to show users and incident reports what changed.'),
				'retention' => $l->t('{retention_detections_days} days; the previous address 1 day'),
				'where' => 'ids_security_changes',
				'protection' => $l->t('Email addresses masked; the previous address encrypted with the server\'s key. Users see their own changes; administrators in incident reports.'),
			],
			DataKind::KnownDevices => [
				'name' => $l->t('Known devices'),
				'what' => $l->t('For browsers a user chose to remember after confirming a login: a keyed fingerprint of a random cookie, the browser and system family, the network, and when it was first and last used.'),
				'why' => $l->t('So that people logging in from their own device are not asked to confirm again, where the reason allows it.'),
				'retention' => $l->t('%s after the last use, or until the user removes it', [TextRenderer::duration(KnownDevices::DURATION, $l)]),
				'where' => 'ids_known_devices',
				'protection' => $l->t('Only a keyed fingerprint of the cookie. Users see and remove their own devices.'),
			],
			DataKind::TokenOrigins => [
				'name' => $l->t('App password origins'),
				'what' => $l->t('Where each app password was created: the address and the time.'),
				'why' => $l->t('To recognise an app password that is used from somewhere else at the same time.'),
				'retention' => $l->t('30 days'),
				'where' => 'ids_token_origin',
				'protection' => $l->t('Addresses in clear. Administrators see them in incident reports.'),
			],
			DataKind::Decoys => [
				'name' => $l->t('Decoy credentials'),
				'what' => $l->t('The label, the optional login name, a keyed fingerprint of the secret, and when it was last used.'),
				'why' => $l->t('To recognise anyone who uses a decoy. The secret itself is never stored.'),
				'retention' => $l->t('Until you delete the decoy'),
				'where' => 'ids_decoys',
				'protection' => $l->t('The secret only as a keyed fingerprint. Administrators see the label and login name. Who created a decoy is kept when that account is deleted.'),
			],
			DataKind::BlocklistRanges => [
				'name' => $l->t('Blocklists and network lists'),
				'what' => $l->t('The address ranges of the lists you enabled, and per list and day the number of matches and the last %s matched addresses.', [(string)BlocklistStatMapper::SAMPLE_SIZE]),
				'why' => $l->t('To refuse or recognise addresses on these lists without asking an outside service.'),
				'retention' => $l->n('Ranges until the list is switched off; matches %n day', 'Ranges until the list is switched off; matches %n days', BlocklistStatMapper::RETENTION_DAYS),
				'where' => 'ids_blocklist_ranges, ids_blocklist_stats',
				'protection' => $l->t('Public address ranges, and the matched addresses in clear, which administrators see per list.'),
			],
			DataKind::RequestExcerpts => [
				'name' => $l->t('Excerpts of suspicious requests'),
				'what' => $l->t('The parameter name, the matched signatures and at most 200 characters of the value, never from password fields, and not for parameters whose name suggests a secret such as a PIN, a code or a key.'),
				'why' => $l->t('To show exactly what matched, so you can tell an attack from a false alarm.'),
				'retention' => $l->t('{retention_detections_days} days, with the detection'),
				'where' => 'ids_detections',
				'protection' => $l->t('In clear, quoted so that nothing in them becomes a link. Administrators see them with the detection and in alert emails.'),
			],
			DataKind::CacheCounters => [
				'name' => $l->t('Short-lived counters'),
				'what' => $l->t('Counters per address or account in the memory cache, and the failed logins, blocklist matches and detection hits that wait there until they are written to the database.'),
				'why' => $l->t('To recognise fast attacks without writing to the database on every request.'),
				'retention' => $l->t('Minutes, at most an hour; counts that wait to be written usually a few minutes, at most a day'),
				'where' => $l->t('memory cache'),
				'protection' => $l->t('Keyed by fingerprints of addresses and accounts. Counts that wait to be written list the accounts and addresses in clear, like the tables they go to.'),
			],
			DataKind::AccountState => [
				'name' => $l->t('Account state'),
				'what' => $l->t('Per account: when the password was last checked against the breach list and whether it was found there; whether a new password is required; when the oldest security event happened that the user could only be told about inside Nextcloud; which second factors were set up after a login that proved only the password, and when; when the last confirmation codes were sent; and when the user was last reminded of app passwords and devices they have not used for 3 months.'),
				'why' => $l->t('To check each password only as often as needed, to ask for a new one at the next login, to show users without a working email address their security events once at their next login, to keep a second factor that whoever had only the password could have set up from confirming logins for a while, to send at most five codes an hour, and to send that reminder at most once a month.'),
				'retention' => $l->t('Until the account is deleted. The time of the oldest unseen event until the user saw it. A second factor\'s mark for %s, or until the factor is removed or set up again after a confirmed login; after a login that was not confirmed, only until then. The times of the codes for an hour.', [TextRenderer::duration(UntrustedSecondFactors::PASSWORD_DELAY, $l)]),
				'where' => $l->t('user preferences'),
				'protection' => $l->t('In the user\'s preferences. Never shown, except what the user\'s own security page says about it.'),
			],
			DataKind::ConfigSnapshot => [
				'name' => $l->t('Settings snapshot'),
				'what' => $l->t('A keyed hash of each watched security setting, and its value where it is not secret.'),
				'why' => $l->t('To recognise security settings that were changed outside the web interface.'),
				'retention' => $l->t('Replaced at every check'),
				'where' => 'ids_config_snapshot',
				'protection' => $l->t('Values only as keyed hashes; secret values are never kept in clear. Administrators see changes as detections.'),
			],
			DataKind::Approvals => [
				'name' => $l->t('Approval requests'),
				'what' => $l->t('Who asked for which change, who decided, and when.'),
				'why' => $l->t('So that a second administrator can approve new administrators.'),
				'retention' => $l->n('%n day after the decision', '%n days after the decision', ApprovalService::RETENTION_DAYS),
				'where' => 'ids_approvals',
				'protection' => $l->t('Accounts in clear. Administrators see them. Who asked or decided is kept when that account is deleted.'),
			],
			DataKind::TrustedNetworks => [
				'name' => $l->t('Trusted networks'),
				'what' => $l->t('Per account: the networks the user confirmed as their own with "Yes, it was me", and when.'),
				'why' => $l->t('So that logins from these networks are not asked for an extra confirmation again.'),
				'retention' => $l->n('%n day, or until the user removes the network', '%n days, or until the user removes the network', intdiv(TrustedNetworks::DURATION, 86400)),
				'where' => 'ids_trusted_networks',
				'protection' => $l->t('Networks in clear. Users see and remove their own.'),
			],
			DataKind::UnconfirmedSessions => [
				'name' => $l->t('Unconfirmed logins'),
				'what' => $l->t('A fingerprint of each session whose login still waits for its confirmation or was refused, never the session id itself; for a waiting or refused login also its address, why it needs confirmation, until when it may wait and how often its email code was tried.'),
				'why' => $l->t('So that such a session cannot skip the confirmation by coming back through its remember-me cookie, and so that a login nobody comes back to is ended and the user told.'),
				'retention' => $l->t('Until the login is confirmed or ended, at most as long as a remembered login lasts'),
				'where' => 'ids_step_up_sessions',
				'protection' => $l->t('Sessions only as fingerprints; addresses in clear. Not shown on any page.'),
			],
			DataKind::LockLinks => [
				'name' => $l->t('Lock links'),
				'what' => $l->t('Per link: the account, a keyed fingerprint of the link (never the link itself), the masked address it was sent to, and when it was used and from which address.'),
				'why' => $l->t('So that the owner of an account\'s previous email address can lock the account once with the link from the email.'),
				'retention' => $l->n('%n day', '%n days', intdiv(LockLinks::TTL, 86400)),
				'where' => 'ids_lock_links',
				'protection' => $l->t('Only a keyed fingerprint of the link; the address it was sent to masked. Administrators see when and from where it was used.'),
			],
			DataKind::SecureAccountProgress => [
				'name' => $l->t('"Secure my account" progress'),
				'what' => $l->t('Per account: when the checklist started and why, which steps are done, and when it was finished.'),
				'why' => $l->t('To guide a user through securing their account, and to show you how far they got.'),
				'retention' => $l->t('Until the account is deleted'),
				'where' => $l->t('user preferences'),
				'protection' => $l->t('In the user\'s preferences. The user and administrators see the progress.'),
			],
			DataKind::ResetSuppressions => [
				'name' => $l->t('Held-back password reset emails'),
				'what' => $l->t('Per account flooded with password reset requests: until when its reset emails are held back, and the detection.'),
				'why' => $l->t('So that a flood of reset requests does not fill the person\'s inbox.'),
				'retention' => $l->n('%n day from the first held-back email; until then, no new hold starts for the account', '%n days from the first held-back email; until then, no new hold starts for the account', intdiv(ResetMailSuppressor::PERIOD, 86400)),
				'where' => 'ids_reset_suppressions',
				'protection' => $l->t('Accounts in clear. Administrators see them with the detection.'),
			],
			DataKind::FailedLoginDays => [
				'name' => $l->t('Failed logins per account and day'),
				'what' => $l->t('For each existing account: how many logins failed per hour of a day, and up to 20 addresses they came from with the time of their last failure. Only while users see their security events.'),
				'why' => $l->t('So that users can see on their security page how often someone tried to log in to their account, and from where.'),
				'retention' => $l->n('%n day', '%n days', FailedLoginStats::RETENTION_DAYS),
				'where' => 'ids_user_daily',
				'protection' => $l->t('Addresses in clear. Only the user sees them, on their security page.'),
			],
		};
	}

	/**
	 * @return list<IntrusionDetectionOutgoingData>
	 */
	public function outgoing(IL10N $l): array {
		$outgoing = [];
		foreach ($this->registry->configurable() as $check) {
			if (!$check->sendsData) {
				continue;
			}
			$outgoing[] = [
				'id' => 'check:' . $check->id,
				'name' => $check->texts($l)->name,
				'text' => $check->texts($l)->data,
				'active' => $this->settings->modeState($check->id)->runs(),
				'items' => [],
			];
		}
		$enabled = $this->sources->enabled();
		$outgoing[] = [
			'id' => 'blocklists',
			'name' => $l->t('Blocklist downloads'),
			'text' => $l->t('Nextcloud downloads the lists you enabled from their publishers. Nothing about your server or your users is sent; the publisher sees a download from your server\'s address.'),
			'active' => $enabled !== [],
			'items' => array_map(static fn (BlocklistSource $source): string => $source->name, $enabled),
		];
		return $outgoing;
	}
}
