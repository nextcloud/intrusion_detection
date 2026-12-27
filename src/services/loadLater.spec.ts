/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { showError as realShowError } from '@nextcloud/dialogs'
import { addPasswordConfirmationInterceptors, PasswordConfirmationCancelledError } from '@nextcloud/password-confirmation'
import { afterEach, describe, expect, test, vi } from 'vitest'
import { useAnnouncer } from '../composables/useAnnouncer.ts'
import { loadLater } from './loadLater.ts'
import { isConfirmationCancelled } from './passwordConfirmation.ts'
import { showError } from './toast.ts'

vi.mock('@nextcloud/dialogs', () => ({ showError: vi.fn(), showSuccess: vi.fn(), showWarning: vi.fn() }))
vi.mock('@nextcloud/password-confirmation', async (importOriginal) => ({
	...(await importOriginal<object>()),
	addPasswordConfirmationInterceptors: vi.fn(),
}))

describe('what is loaded after the page', () => {
	afterEach(() => {
		vi.unstubAllGlobals()
		vi.useRealTimers()
	})

	test('the password dialog is ready before the first action', async () => {
		vi.stubGlobal('requestIdleCallback', (callback: () => void) => callback())
		loadLater()
		await vi.waitFor(() => expect(addPasswordConfirmationInterceptors).toHaveBeenCalledOnce())
	})

	test('a toast that cannot be shown is read out', async () => {
		vi.useFakeTimers()
		vi.mocked(realShowError).mockImplementationOnce(() => {
			throw new Error('offline')
		})
		await showError('Not saved')
		vi.advanceTimersByTime(100)
		expect(useAnnouncer().message.value).toBe('Not saved')
	})

	test('a closed password dialog is recognised without its package', () => {
		expect(isConfirmationCancelled(new PasswordConfirmationCancelledError())).toBe(true)
		expect(isConfirmationCancelled(new Error('offline'))).toBe(false)
	})
})
