/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import type { PwdConfirmationMode } from '@nextcloud/password-confirmation'

import axios from '@nextcloud/axios'

/**
 * Load the password dialog and let it watch the requests of axios. Calling it
 * again is cheap: the package adds its interceptors only once.
 */
export async function loadPasswordConfirmation() {
	const confirmation = await import('./lazy/passwordConfirmation.ts')
	confirmation.addPasswordConfirmationInterceptors(axios)
	return confirmation
}

/**
 * The request option that asks for the password first. "Lax" asks when the
 * last confirmation is too old, "Strict" with every request.
 *
 * @param mode - When to ask
 */
export async function withPassword(mode: 'Lax' | 'Strict'): Promise<{ confirmPassword: PwdConfirmationMode }> {
	const { PwdConfirmationMode } = await loadPasswordConfirmation()
	return { confirmPassword: PwdConfirmationMode[mode] }
}

/**
 * Whether the user closed the password dialog.
 *
 * @param error - The error of the request
 */
export function isConfirmationCancelled(error: unknown): boolean {
	return error instanceof Error && error.name === 'PasswordConfirmationCancelledError'
}
