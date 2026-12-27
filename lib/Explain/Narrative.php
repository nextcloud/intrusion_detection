<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Explain;

/**
 * The rendered explanation of one detection: what happened, what Nextcloud
 * did (or would have done), and why it only observed if it did.
 */
final class Narrative {
	/**
	 * @param list<string> $happened
	 * @param list<string> $done
	 * @param ?string $advice what an administrator can do about it; null for a check that no longer exists
	 */
	public function __construct(
		public readonly string $title,
		public readonly array $happened,
		public readonly array $done,
		public readonly ?string $observedBecause,
		public readonly ?string $advice = null,
	) {
	}

	/**
	 * @return array{title: string, happened: list<string>, done: list<string>, observedBecause: ?string, advice: ?string}
	 */
	public function toArray(): array {
		return [
			'title' => $this->title,
			'happened' => $this->happened,
			'done' => $this->done,
			'observedBecause' => $this->observedBecause,
			'advice' => $this->advice,
		];
	}

	/**
	 * @param string $adviceHeading the words before the advice, which ends the text
	 */
	public function toText(string $doneHeading, string $adviceHeading): string {
		$lines = [$this->title, ''];
		foreach ($this->happened as $sentence) {
			$lines[] = $sentence;
		}
		$lines[] = '';
		$lines[] = $doneHeading;
		foreach ($this->done as $sentence) {
			$lines[] = '- ' . $sentence;
		}
		if ($this->observedBecause !== null) {
			$lines[] = '';
			$lines[] = $this->observedBecause;
		}
		if ($this->advice !== null) {
			$lines[] = '';
			$lines[] = $adviceHeading;
			$lines[] = $this->advice;
		}
		return implode("\n", $lines);
	}
}
