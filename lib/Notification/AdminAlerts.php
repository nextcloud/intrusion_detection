<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Notification;

use OCA\IntrusionDetection\AppInfo\Application;
use OCA\IntrusionDetection\Check\CheckRegistry;
use OCA\IntrusionDetection\Config\AppSettings;
use OCA\IntrusionDetection\Db\Detection;
use OCA\IntrusionDetection\Definition\CheckDefinition;
use OCA\IntrusionDetection\Definition\Severity;
use OCA\IntrusionDetection\Explain\DetectionHeadline;
use OCA\IntrusionDetection\Explain\NarrativeBuilder;
use OCA\IntrusionDetection\Notification\Db\AlertMapper;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IL10N;
use OCP\IUser;
use OCP\Notification\IManager as INotificationManager;

/**
 * Tells the administrators about detections, aggregated so that an attack
 * cannot turn into thousands of notifications or emails:
 *
 * - Bell: at most one notification per check, source and hour. Further hits
 *   in that hour only raise the counter it shows (the notifier reads it live).
 *   An attack from many sources is bounded as well: after
 *   {@see CheckDefinition::$adminAlerts} sources of a check in an hour, all
 *   others share one notification that counts them and opens the filtered
 *   list ({@see self::SUBJECT_MANY}). Checks whose every detection names an
 *   account or a decoy that needs help have a much higher limit.
 *   Administration changes and locked accounts ({@see self::FACT_ALERT_KEY},
 *   {@see self::FACT_ALL_ADMINS}, {@see self::FACT_OUTLIVES_APP}) have none:
 *   no attack from outside can raise many of them.
 * - Email: only for detections of at least `notify_admin_email_min_severity`,
 *   and at most one per check and hour. Admins without an email address get
 *   the bell only. The email is queued ({@see MailQueue}) and sent by
 *   {@see self::sendMail()} from a background job, to the administrators of
 *   that moment.
 *
 * A detection with the fact {@see self::FACT_ALERT_KEY} is aggregated per
 * check and that key (bell and email), so that different kinds of changes
 * are each told.
 *
 * A detection with the fact {@see self::FACT_OUTLIVES_APP} is about this
 * app being switched off: the background jobs and the notifier of the app
 * stop with it. Its email is sent at once, and its bell notification goes
 * through the admin notifications of Nextcloud's notifications app, with
 * the text written in each recipient's language when it is sent.
 *
 * The bell notifications are sent in the request that raised the detection,
 * not by a background job: where cron runs through page views, a job can wait
 * for hours, and the first minutes matter most. The limit above and
 * {@see AdminRecipients::MAX} bound what an attack can cause, and the push
 * messages go out together after the last recipient.
 */
class AdminAlerts {
	private ?DetectionHeadline $headlines = null;

	public const SUBJECT = 'detection';
	/** The one notification that the sources beyond the limit share */
	public const SUBJECT_MANY = 'many_detections';
	public const OBJECT_TYPE = 'alert';
	/** Counter source key prefix of the sources an hour's alerts were about: addresses or accounts */
	public const MANY_KEY = '@bell:';
	public const MANY_ACCOUNTS = self::MANY_KEY . 'u';
	/** Counter source key for the email limit, which is per check only */
	public const MAIL_KEY = '@mail';
	/** Detection fact: aggregate by this key instead of the source, for checks that report changes rather than attacks */
	public const FACT_ALERT_KEY = 'alert_key';
	/** Detection fact: also notify the members of the admin group, whatever notify_admin_group says */
	public const FACT_ALL_ADMINS = 'alert_all_admins';
	/** Detection fact: the detection stops this app; tell at once, by means that outlive it */
	public const FACT_OUTLIVES_APP = 'alert_outlives_app';
	/** Detection fact: email it whatever notify_admin_email_min_severity says, as the detection is about that setting going quiet */
	public const FACT_ALWAYS_EMAIL = 'alert_always_email';
	/** The notifications app's notifier that shows a text given when sending */
	public const OUTLIVING_APP = 'admin_notifications';
	public const OUTLIVING_SUBJECT = 'cli';

	public const BELL_SENT = 'sent';
	public const BELL_AGGREGATED = 'aggregated';
	/** Told by the one notification that the sources beyond the limit share */
	public const BELL_SHARED = 'shared';
	public const EMAIL_SENT = 'sent';
	public const EMAIL_QUEUED = 'queued';
	public const EMAIL_LIMITED = 'limited';
	public const EMAIL_BELOW_SEVERITY = 'below_severity';
	public const EMAIL_NO_ADDRESS = 'no_address';
	public const EMAIL_FAILED = 'failed';

	public function __construct(
		private readonly AlertMapper $alerts,
		private readonly AdminRecipients $recipients,
		private readonly INotificationManager $notifications,
		private readonly Mails $mails,
		private readonly AppSettings $settings,
		private readonly NarrativeBuilder $narratives,
		private readonly CheckRegistry $registry,
		private readonly UserMessages $messages,
		private readonly AdminLinks $links,
		private readonly ITimeFactory $timeFactory,
		private readonly MailQueue $queue,
		private readonly MailReach $reach,
	) {
	}

	/**
	 * @param int $hits the hits of the detection this alert stands for
	 * @return array{alert: string, hits: int, bell: string, email: string, recipients: int}
	 */
	public function alert(Detection $detection, int $hits = 1): array {
		$now = $this->timeFactory->getTime();
		$bucket = intdiv($now, 3600);
		$checkId = $detection->getCheckId();
		[$alertId, $first] = $this->alerts->hit($checkId, self::sourceKey($detection), $bucket, (string)$detection->getId(), $now, $hits);
		// Group members are only looked up when a notification or an email is sent.
		$recipients = null;
		$allAdmins = self::reachesAdminGroup($detection);
		$outlives = ($detection->getExplanationData()['facts'][self::FACT_OUTLIVES_APP] ?? false) === true;
		$load = function () use (&$recipients, $allAdmins): array {
			return $recipients ??= $this->recipients->users($allAdmins);
		};

		$bell = self::BELL_AGGREGATED;
		if ($first) {
			$many = $this->countSource($detection, $bucket, $now);
			if ($many === null) {
				$bell = self::BELL_SENT;
				$this->alerts->setRecipients($alertId, count($load()));
				$this->ring($load(), function (IUser $user) use ($outlives, $detection, $alertId, $checkId, $now): void {
					if ($outlives) {
						$this->notifyOutliving($detection, $user, $now);
						return;
					}
					$this->notify($user, self::SUBJECT, ['alert' => $alertId, 'detection' => (string)$detection->getId(), 'check' => $checkId], $now);
				});
			} else {
				$bell = self::BELL_SHARED;
				// Told already, by the request that went over the limit first. Of parallel ones, one claims it.
				$told = $many['recipients'];
				if ($told === null) {
					$told = count($load());
					if ($this->alerts->claim($many['id'], $told)) {
						$this->ring($load(), function (IUser $user) use ($many, $checkId, $now): void {
							$this->notify($user, self::SUBJECT_MANY, ['alert' => $many['id'], 'check' => $checkId], $now);
						});
					}
				}
				$this->alerts->setRecipients($alertId, $told);
			}
		}

		$email = $this->email($detection, $load, $allAdmins, $outlives, $bucket, $now);
		$counter = $this->alerts->find($alertId);
		return [
			'alert' => $alertId,
			'hits' => $counter['hits'] ?? 1,
			'bell' => $bell,
			'email' => $email,
			'recipients' => $recipients === null ? ($counter['recipients'] ?? 0) : count($recipients),
		];
	}

	/**
	 * Count the source of a new alert towards the limit of its check.
	 *
	 * Each request counts itself before it reads the number, so parallel
	 * requests never send more single notifications than the limit.
	 *
	 * @return ?array{id: string, recipients: ?int} the counter all sources beyond the limit share, or null when this source gets its own notification
	 */
	private function countSource(Detection $detection, int $bucket, int $now): ?array {
		$facts = $detection->getExplanationData()['facts'] ?? [];
		[$kind] = explode(':', self::sourceKey($detection));
		if (!in_array($kind, ['ip', 'u'], true) || ($facts[self::FACT_ALL_ADMINS] ?? false) === true || ($facts[self::FACT_OUTLIVES_APP] ?? false) === true) {
			return null;
		}
		$definition = $this->registry->find($detection->getCheckId());
		$limit = $definition?->adminAlerts ?? CheckDefinition::ADMIN_ALERTS;
		$key = self::MANY_KEY . $kind;
		if ($definition !== null && $definition->accountAlerts !== null && $detection->getUid() !== null) {
			// Counted apart, so that the addresses of an attack do not use up the limit of the accounts it got into.
			$limit = $definition->accountAlerts;
			$key .= ':account';
		}
		[$id] = $this->alerts->hit($detection->getCheckId(), $key, $bucket, (string)$detection->getId(), $now);
		$counter = $this->alerts->find($id);
		return $counter !== null && $counter['hits'] > $limit ? ['id' => $id, 'recipients' => $counter['recipients']] : null;
	}

	/**
	 * Notify every recipient. Push messages are held back until the last one,
	 * so they are one request to the push service.
	 *
	 * @param list<IUser> $users
	 * @param \Closure(IUser): void $notify
	 */
	private function ring(array $users, \Closure $notify): void {
		$deferred = $this->notifications->defer();
		try {
			foreach ($users as $user) {
				$notify($user);
			}
		} finally {
			if ($deferred) {
				$this->notifications->flush();
			}
		}
	}

	/**
	 * @param array<string, string> $parameters
	 */
	private function notify(IUser $user, string $subject, array $parameters, int $now): void {
		$notification = $this->notifications->createNotification();
		$notification->setApp(Application::APP_ID)
			->setUser($user->getUID())
			->setDateTime(new \DateTime('@' . $now))
			->setObject(self::OBJECT_TYPE, $parameters['alert'])
			->setSubject($subject, $parameters);
		$this->notifications->notify($notification);
	}

	/**
	 * "Credential stuffing from 203.0.113.7", "One account attacked from many places: alice".
	 */
	public function headline(Detection $detection, IL10N $l): string {
		return $this->headlines()->headline($detection, $l);
	}

	/**
	 * The headline the detection's check gives it, if it names its detections itself.
	 */
	public function customHeadline(Detection $detection, IL10N $l): ?string {
		return $this->headlines()->custom($detection, $l);
	}

	public function checkName(string $checkId, IL10N $l): string {
		return $this->headlines()->checkName($checkId, $l);
	}

	private function headlines(): DetectionHeadline {
		return $this->headlines ??= new DetectionHeadline($this->registry);
	}

	/**
	 * The key detections are aggregated by: the address, else the account,
	 * else the whole server.
	 */
	public static function sourceKey(Detection $detection): string {
		$alertKey = self::alertKey($detection);
		if ($alertKey !== null) {
			return $alertKey;
		}
		if ($detection->getIp() !== null) {
			return 'ip:' . $detection->getIp();
		}
		if ($detection->getUid() !== null) {
			return 'u:' . $detection->getUid();
		}
		return 'instance';
	}

	/**
	 * "k:" and a hash of the detection's alert key, short enough for the
	 * counter table whatever the key is; null without one.
	 */
	private static function alertKey(Detection $detection): ?string {
		$key = $detection->getExplanationData()['facts'][self::FACT_ALERT_KEY] ?? null;
		return is_string($key) && $key !== '' ? 'k:' . substr(hash('sha256', $key), 0, 40) : null;
	}

	/**
	 * @param \Closure(): list<IUser> $recipients
	 */
	private function email(Detection $detection, \Closure $recipients, bool $allAdmins, bool $sendNow, int $bucket, int $now): string {
		$minimum = Severity::tryFrom($this->settings->notifyAdminEmailMinSeverity());
		$severity = Severity::tryFrom($detection->getSeverity());
		$always = ($detection->getExplanationData()['facts'][self::FACT_ALWAYS_EMAIL] ?? false) === true;
		if (!$always && ($minimum === null || $severity === null || !$severity->atLeast($minimum))) {
			return self::EMAIL_BELOW_SEVERITY;
		}
		$mailKey = self::alertKey($detection);
		$mailKey = $mailKey === null ? self::MAIL_KEY : self::MAIL_KEY . ':' . $mailKey;
		// The hour's email went out already: the recipients are not even looked up.
		if ($this->alerts->exists($detection->getCheckId(), $mailKey, $bucket)) {
			return self::EMAIL_LIMITED;
		}
		// Without an address the hour's email is not used up, so an admin who adds one still gets it.
		if ($this->recipients->knownWithoutEmail($allAdmins)) {
			return self::EMAIL_NO_ADDRESS;
		}
		if ($this->withAddress($recipients()) === []) {
			$this->recipients->rememberWithoutEmail($allAdmins);
			return self::EMAIL_NO_ADDRESS;
		}
		[, $first] = $this->alerts->hit($detection->getCheckId(), $mailKey, $bucket, (string)$detection->getId(), $now);
		if (!$first) {
			return self::EMAIL_LIMITED;
		}
		if ($sendNow) {
			return $this->sendMail($detection) > 0 ? self::EMAIL_SENT : self::EMAIL_FAILED;
		}
		$this->queue->admins((string)$detection->getId());
		return self::EMAIL_QUEUED;
	}

	/**
	 * A bell notification that Nextcloud's notifications app shows without
	 * this app, with the headline, what happened and what to do as its text.
	 */
	private function notifyOutliving(Detection $detection, IUser $user, int $now): void {
		$l = $this->messages->l10nFor($user);
		[$subject, $message] = $this->messages->asReader($user, $l, function () use ($detection, $l): array {
			$narrative = $this->narratives->build($detection, $l);
			return [$this->headline($detection, $l), implode(' ', [...$narrative->happened, ...($narrative->advice === null ? [] : [$narrative->advice])])];
		});
		$notification = $this->notifications->createNotification();
		$notification->setApp(self::OUTLIVING_APP)
			->setUser($user->getUID())
			->setDateTime(new \DateTime('@' . $now))
			->setObject(Application::APP_ID, (string)$detection->getId())
			->setSubject(self::OUTLIVING_SUBJECT, ['subject' => self::plain($subject), 'parameters' => []])
			->setMessage(self::OUTLIVING_SUBJECT, ['message' => self::plain($message), 'parameters' => []]);
		$this->notifications->notify($notification);
	}

	/**
	 * One line without placeholders, as the notifications app reads the text as a rich string.
	 */
	private static function plain(string $text): string {
		return str_replace(['{', '}'], ['(', ')'], Mails::clean($text));
	}

	/**
	 * Whether the alert about a detection also goes to the admin group,
	 * whatever `notify_admin_group` says ({@see AdminRecipients}).
	 */
	public static function reachesAdminGroup(Detection $detection): bool {
		return ($detection->getExplanationData()['facts'][self::FACT_ALL_ADMINS] ?? false) === true;
	}

	/**
	 * Send the queued alert email about a detection to every administrator
	 * with an email address.
	 *
	 * @return int how many emails were handed to the mail server
	 */
	public function sendMail(Detection $detection): int {
		$allAdmins = self::reachesAdminGroup($detection);
		$sent = 0;
		foreach ($this->withAddress($this->recipients->users($allAdmins)) as $user) {
			if ($this->mails->send($user, $this->mailFor($detection, $user))) {
				$sent++;
			}
		}
		return $sent;
	}

	/**
	 * @param list<IUser> $users
	 * @return list<IUser>
	 */
	private function withAddress(array $users): array {
		return array_values(array_filter($users, fn (IUser $u): bool => $this->reach->hasAddress($u)));
	}

	/**
	 * The alert email about a detection, in the recipient's language and
	 * time zone.
	 */
	public function mailFor(Detection $detection, IUser $user): MailContent {
		$l = $this->messages->l10nFor($user);
		return $this->messages->asReader($user, $l, function () use ($detection, $l): MailContent {
			$narrative = $this->narratives->build($detection, $l);
			$headline = $this->headline($detection, $l);
			$paragraphs = $narrative->happened;
			if ($narrative->observedBecause !== null) {
				$paragraphs[] = $narrative->observedBecause;
			}
			$closing = $narrative->advice === null ? [] : [$l->t('What you can do: %s', [$narrative->advice])];
			$closing[] = $l->t('Further detections of this kind within the hour are not emailed. You find all of them on the admin page.');
			return new MailContent(
				templateId: 'intrusion_detection.adminAlert',
				subject: $l->t('Intrusion detection: %s', [$headline]),
				heading: $headline,
				paragraphs: $paragraphs,
				listHeading: $detection->isEnforced() ? $l->t('What Nextcloud did:') : $l->t('What Nextcloud would have done:'),
				listItems: $narrative->done,
				buttonText: $l->t('Open intrusion detection'),
				buttonUrl: $this->links->detection((string)$detection->getId()),
				language: $l->getLanguageCode(),
				closing: $closing,
			);
		});
	}
}
