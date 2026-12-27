/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { expect, test } from '@playwright/test'
import { ADMIN, logIn } from './server.ts'

test('an administrator logs in and opens the admin page', async ({ page }) => {
	const errors: string[] = []
	page.on('pageerror', (error) => errors.push(error.message))

	await logIn(page, ADMIN.name, ADMIN.password)
	await page.goto('/index.php/settings/admin/intrusion_detection')

	await expect(page.getByRole('tab', { name: 'Overview' })).toHaveAttribute('aria-selected', 'true')
	await page.getByRole('tab', { name: 'Protection' }).click()
	await expect(page.getByRole('tabpanel')).toContainText('Credential stuffing')
	await page.getByRole('tab', { name: 'Blocks' }).click()
	await expect(page.getByRole('tabpanel')).toContainText('How blocks escalate')
	expect(errors).toEqual([])
})
