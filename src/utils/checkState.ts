/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import type { CheckRef, Mode } from '../types.ts'

/**
 * The mode to show for a check outside its row. Learning mode is shown once
 * in the status strip; here the check keeps its own mode.
 *
 * @param check - A check
 */
export function shownMode(check: Pick<CheckRef, 'mode'>): Mode {
	const { effective, configured, reason } = check.mode
	return effective === 'protect' || (reason === 'learning' && configured === 'protect') ? 'protect' : effective
}
