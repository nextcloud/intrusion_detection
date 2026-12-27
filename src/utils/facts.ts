/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import type { Detection, ReviewState, Severity } from '../types.ts'

import { severityLabel } from '../store.ts'
import { severityTone } from './checkIcons.ts'
import { APP_ID, formatNumber, reviewLabel } from './format.ts'
import { n, t } from './l10n.ts'

/**
 * The address and the account of a detection, as far as its title does not
 * name them.
 *
 * @param detection - A detection
 * @param title - What its row says already
 */
export function detectionSubject(detection: Detection, title: string): string[] {
	const facts: string[] = []
	if (detection.ip !== null && !title.includes(detection.ip)) {
		facts.push(detection.ip)
	}
	if (detection.uid !== null && !title.includes(detection.uid)) {
		facts.push(t(APP_ID, 'account {account}', { account: detection.uid }))
	}
	return facts
}

/**
 * Low and medium severity are a plain word in the second line; the higher
 * ones have a mark of their own.
 *
 * @param severity - The severity
 */
export function severityFact(severity: Severity): string[] {
	return severityTone(severity) === 'neutral' ? [severityLabel(severity)] : []
}

/**
 * The second line of a detection's row: only what its sentence does not say
 * already, e.g. "10 failures", "6 accounts".
 *
 * @param detection - A detection
 */
export function detectionFacts(detection: Detection): string[] {
	const { checkName, counts, hits, review, summary } = detection
	const { failures, accounts, addresses } = counts
	const facts = detectionSubject(detection, summary)
	if (summary !== '' && !summary.includes(checkName)) {
		facts.unshift(checkName)
	}
	facts.unshift(...severityFact(detection.severity))
	if (failures !== null && failures > 0) {
		facts.push(n(APP_ID, '{count} failure', '{count} failures', failures, { count: formatNumber(failures) }))
	}
	if (accounts !== null && accounts > 1) {
		facts.push(n(APP_ID, '{count} account', '{count} accounts', accounts, { count: formatNumber(accounts) }))
	}
	if (addresses !== null && addresses > 1) {
		facts.push(n(APP_ID, '{count} address', '{count} addresses', addresses, { count: formatNumber(addresses) }))
	}
	if (hits > 1) {
		facts.push(n(APP_ID, 'seen {count} time', 'seen {count} times', hits, { count: formatNumber(hits) }))
	}
	if (review !== null) {
		facts.push(reviewLabel(review.state as ReviewState))
	}
	return facts
}
