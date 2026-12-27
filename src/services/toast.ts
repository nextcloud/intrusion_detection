/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { useAnnouncer } from '../composables/useAnnouncer.ts'
import { logger } from './logger.ts'

/** The toasts bring the file picker's translations along, so they are no part of the first load */
export const loadToasts = () => import('./lazy/toasts.ts')

/**
 * Show a toast; a screen reader still hears the message if the toasts cannot be loaded.
 *
 * @param kind - The function of `@nextcloud/dialogs`
 * @param message - The translated message
 */
async function show(kind: 'showError' | 'showSuccess' | 'showWarning', message: string): Promise<void> {
	try {
		(await loadToasts())[kind](message)
	} catch (error) {
		logger.error('A toast could not be shown', { error })
		useAnnouncer().announce(message)
	}
}

export const showError = (message: string) => show('showError', message)
export const showSuccess = (message: string) => show('showSuccess', message)
export const showWarning = (message: string) => show('showWarning', message)
