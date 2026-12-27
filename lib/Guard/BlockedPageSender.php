<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Guard;

/**
 * Prints an answer and ends the request, for {@see BlockedPage}. A class of
 * its own, so that tests can replace it.
 *
 * Ending the request in a guard is a workaround: core prints the plain text
 * of a refusal itself and has no hook for another answer.
 */
class BlockedPageSender {
	/**
	 * @param array<string, string> $headers
	 */
	public function send(int $status, array $headers, string $body): void {
		http_response_code($status);
		foreach ($headers as $name => $value) {
			header($name . ': ' . $value);
		}
		echo $body;
		exit();
	}
}
