<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Response;

use OC\Authentication\Token\IProvider as PrivateTokenProvider;
use OCP\Authentication\Token\IProvider;
use OCP\Authentication\Token\IToken;

/**
 * Looks up and invalidates single sessions and app passwords by their
 * database id, without touching the account's other devices.
 */
class Tokens {
	/** Token names are user agents or chosen names; long ones are cut */
	public const MAX_NAME = 100;

	public function __construct(
		private readonly IProvider $tokenProvider,
		private readonly PrivateTokenProvider $tokenLookup,
	) {
	}

	/**
	 * The token with this id, if it exists and belongs to the account.
	 */
	public function find(string $uid, int $tokenId): ?IToken {
		try {
			// The public provider can only look tokens up by their secret.
			$token = $this->tokenLookup->getTokenById($tokenId);
		} catch (\Throwable) {
			return null;
		}
		return $token->getUID() === $uid ? $token : null;
	}

	/**
	 * Invalidate one token of the account.
	 *
	 * @return ?array{id: int, name: string} what was invalidated, or null if the token no longer exists
	 */
	public function invalidate(string $uid, int $tokenId): ?array {
		$token = $this->find($uid, $tokenId);
		if ($token === null) {
			return null;
		}
		$this->tokenProvider->invalidateTokenById($uid, $tokenId);
		return ['id' => $tokenId, 'name' => self::name($token)];
	}

	/**
	 * Invalidate every session and app password of the account. Pending
	 * remote wipes are left alone: such a token logs nobody in, and the
	 * device it belongs to only learns from it that it must be wiped.
	 *
	 * @return list<array{id: int, name: string}> what was invalidated
	 */
	public function invalidateAll(string $uid): array {
		$ended = [];
		foreach ($this->tokenLookup->getTokenByUser($uid) as $token) {
			if ($token->getType() === IToken::WIPE_TOKEN) {
				continue;
			}
			$this->tokenProvider->invalidateTokenById($uid, $token->getId());
			$ended[] = ['id' => $token->getId(), 'name' => self::name($token)];
		}
		return $ended;
	}

	/**
	 * Invalidate every browser session of the account except one. App
	 * passwords, connected devices and pending remote wipes are left alone.
	 *
	 * @return int how many sessions were ended
	 */
	public function invalidateSessionsExcept(string $uid, int $keepTokenId): int {
		$ended = 0;
		foreach ($this->tokenLookup->getTokenByUser($uid) as $token) {
			if ($token->getType() !== IToken::TEMPORARY_TOKEN || $token->getId() === $keepTokenId || $token->getUID() !== $uid) {
				continue;
			}
			$this->tokenProvider->invalidateTokenById($uid, $token->getId());
			$ended++;
		}
		return $ended;
	}

	/**
	 * How many browser sessions the account has besides one.
	 */
	public function countSessionsExcept(string $uid, ?int $keepTokenId): int {
		$count = 0;
		foreach ($this->tokenLookup->getTokenByUser($uid) as $token) {
			if ($token->getType() === IToken::TEMPORARY_TOKEN && $token->getId() !== $keepTokenId && $token->getUID() === $uid) {
				$count++;
			}
		}
		return $count;
	}

	/**
	 * Whether the token is a browser session of the account.
	 */
	public function isSession(string $uid, int $tokenId): bool {
		return $this->find($uid, $tokenId)?->getType() === IToken::TEMPORARY_TOKEN;
	}

	public static function name(IToken $token): string {
		return self::cleanName($token->getName());
	}

	/**
	 * A token name without control characters, cut to MAX_NAME characters.
	 */
	public static function cleanName(string $name): string {
		$name = trim((string)preg_replace('/[\x00-\x1f\x7f]+/u', ' ', $name));
		return mb_strlen($name) > self::MAX_NAME ? mb_substr($name, 0, self::MAX_NAME - 1) . '…' : $name;
	}
}
