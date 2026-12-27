<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Confirm;

use OCA\IntrusionDetection\Audit\AuditLogger;
use OCA\IntrusionDetection\Cache\Caches;
use OCA\IntrusionDetection\Check\Checks\AdminAppPassword\AdminAppPassword;
use OCA\IntrusionDetection\Check\Checks\AdminAppPassword\AdminAppPasswordFacts;
use OCA\IntrusionDetection\Config\AppSettings;
use OCA\IntrusionDetection\Crypto\Fingerprinter;
use OCA\IntrusionDetection\Db\DetectionMapper;
use OCA\IntrusionDetection\Detection\CommonFacts;
use OCA\IntrusionDetection\Detection\DetectionDraft;
use OCA\IntrusionDetection\LoginHistory\LoginHistory;
use OCA\IntrusionDetection\Net\RangeCodec;
use OCA\IntrusionDetection\Net\SourceKey;
use OCA\IntrusionDetection\Response\ResponseEngine;
use OCA\IntrusionDetection\TrustedNetwork\ITrustedNetworks;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IUser;
use Psr\Container\ContainerInterface;
use Psr\Log\LoggerInterface;

/**
 * "Administrators use app passwords from known networks only"
 * (`admin_app_password_networks_only`, off by default): an app password
 * needs no confirmation, so a copied one works from anywhere. While the
 * switch is on, an app password or Bearer token of an administrator is
 * refused outside
 *
 * - the trusted networks (`risky_network_office_networks`), and
 * - the networks the account trusts itself, after "Yes, it was me".
 *
 * Only the use is refused: the app password stays, and works again from a
 * known network or once the network is allowed. Logins in the browser are
 * never affected.
 *
 * With the switch off this costs nothing. Otherwise a request with an app
 * password from outside the trusted networks costs the account's groups
 * (cached by core) and, when it is not in the admin group, the
 * delegations (one query); for an administrator one more query for the
 * account's own networks.
 */
class AdminAppPasswords {
	/** The namespace of its memory cache in {@see Caches} */
	public const CACHE = 'admin-app-passwords';
	/** A refusal is recorded once per account, network and this many seconds */
	public const INTERVAL = 3600;
	/** Refusals from a network that follow each other within this time are one detection, and so one question */
	private const MERGE_WINDOW = 86400;
	/** The use of app passwords is looked at this far back */
	private const LOOKBACK = 30 * 86400;
	private const MAX_NETWORKS = 50;

	/** @var array<string, bool> the answers of this request, by account and network */
	private array $answers = [];

	public function __construct(
		private readonly AppSettings $settings,
		private readonly Administrators $administrators,
		private readonly ITrustedNetworks $trustedNetworks,
		private readonly Caches $caches,
		private readonly ITimeFactory $timeFactory,
		private readonly ContainerInterface $container,
		private readonly AuditLogger $audit,
		private readonly LoggerInterface $logger,
	) {
	}

	/**
	 * Whether an app password of the account may not be used from the
	 * address. An unknown address counts as outside every network.
	 */
	public function refuses(IUser $user, ?SourceKey $source): bool {
		if (!$this->settings->isEnabled() || !$this->settings->adminAppPasswordNetworksOnly()) {
			return false;
		}
		if ($source !== null && RangeCodec::firstContaining($this->settings->riskyNetworkOfficeNetworks(), $source) !== null) {
			return false;
		}
		$key = $user->getUID() . "\0" . ($source?->netKey ?? '');
		return $this->answers[$key] ??= $this->administrators->isAdministrator($user)
			&& ($source === null || !$this->trustedNetworks->isTrusted($user->getUID(), $source));
	}

	/**
	 * Record a refused use, which tells the account. Apps try again all the
	 * time, so only the first refusal per network and hour is recorded. A
	 * failure is logged: the request is refused all the same.
	 *
	 * @param ?int $tokenId the app password
	 */
	public function recordRefusal(IUser $user, ?SourceKey $source, ?int $tokenId, ?string $userAgent): void {
		try {
			$draft = new DetectionDraft(
				checkId: AdminAppPassword::ID,
				source: $source,
				uid: $user->getUID(),
				facts: new AdminAppPasswordFacts($source?->netKey, $tokenId, new CommonFacts(sessionTokenIds: $tokenId === null ? null : [$tokenId])),
				merge: DetectionDraft::MERGE_NETWORK_USER,
				mergeWindow: self::MERGE_WINDOW,
				userAgent: $userAgent === '' ? null : $userAgent,
				tokenId: $tokenId,
			);
			if (!$this->isFirst($draft, $source?->netKey ?? '-')) {
				return;
			}
			$this->audit->log('app password of administrator %s refused: used from %s, outside the known networks', ['uid' => $user->getUID(), 'ip' => $source?->ip ?? 'an unknown address']);
			$this->container->get(ResponseEngine::class)->handle($draft);
		} catch (\Throwable $e) {
			$this->logger->error('Intrusion detection could not record a refused app password', ['exception' => $e]);
		}
	}

	/**
	 * The networks the administrators used app passwords from in the last
	 * 30 days that are not known: what is refused while the switch is on,
	 * so that it can be seen before switching it on.
	 *
	 * @return list<array{uid: string, displayName: string, network: string, lastUsedAt: int}> the last use first
	 */
	public function unknownNetworks(): array {
		$admins = $this->administrators->all();
		$used = $this->container->get(LoginHistory::class)->appPasswordNetworks(
			array_map('strval', array_keys($admins)),
			$this->timeFactory->getTime() - self::LOOKBACK,
			self::MAX_NETWORKS,
		);
		$list = [];
		foreach ($used as $use) {
			$source = SourceKey::tryFromIp($use['ip']);
			$known = $source !== null && (RangeCodec::firstContaining($this->settings->riskyNetworkOfficeNetworks(), $source) !== null
				|| $this->trustedNetworks->isTrusted($use['uid'], $source));
			if (!$known) {
				$list[] = ['uid' => $use['uid'], 'displayName' => $admins[$use['uid']]->getDisplayName(), 'network' => $use['network'], 'lastUsedAt' => $use['lastUsedAt']];
			}
		}
		return $list;
	}

	private function isFirst(DetectionDraft $draft, string $network): bool {
		$fingerprinter = $this->container->get(Fingerprinter::class);
		$shared = $this->caches->shared(self::CACHE);
		if ($shared !== null) {
			return $shared->add($fingerprinter->lookup(self::CACHE, (string)$draft->uid, $network), 1, self::INTERVAL);
		}
		$mergeKey = $draft->mergeKey($fingerprinter);
		return $mergeKey === null
			|| $this->container->get(DetectionMapper::class)->findMergeable($mergeKey, $this->timeFactory->getTime() - self::INTERVAL) === null;
	}
}
