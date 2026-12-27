/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { loadPasswordConfirmation } from './passwordConfirmation.ts'
import { loadToasts } from './toast.ts'

/**
 * Load what only an action needs, the toasts and the password dialog, once
 * the page is shown and the browser has nothing else to do.
 *
 * They are not left until the first action: a toast about a lost connection
 * must not need the connection, and the password dialog takes the time it is
 * loaded for the time the page was, to tell how old the last confirmation is.
 */
export function loadLater(): void {
	// What fails here is loaded again when it is needed
	const load = () => Promise.allSettled([loadToasts(), loadPasswordConfirmation()])
	if ('requestIdleCallback' in window) {
		window.requestIdleCallback(load, { timeout: 3000 })
	} else {
		setTimeout(load, 1000)
	}
}
