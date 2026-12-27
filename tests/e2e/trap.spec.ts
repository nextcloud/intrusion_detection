/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { expect, test } from '@playwright/test'
import { ADMIN, from, logIn, randomAddress } from './server.ts'

test('a trap blocks an address and an administrator lifts the block', async ({ page, request }) => {
	const address = randomAddress()
	const visit = async (path: string) => (await request.get(path, { headers: from(address) })).status()

	expect(await visit('/index.php/login')).toBe(200)
	await visit('/index.php/wp-login.php')
	expect(await visit('/index.php/login'), 'the address is blocked').toBe(403)

	await logIn(page, ADMIN.name, ADMIN.password)
	await page.goto('/index.php/settings/admin/intrusion_detection#blocks')
	const block = page.getByTestId('ban-row').filter({ has: page.getByText(address, { exact: true }) })
	await expect(block).toContainText('Trap URLs')
	await block.getByRole('button', { name: `Lift the block of ${address}` }).click()

	const dialog = page.getByRole('dialog', { name: `Lift the block of ${address}?` })
	await dialog.getByLabel('Why are you lifting it?').fill('Our own scanner')
	await dialog.getByRole('button', { name: 'Lift' }).click()

	await expect(dialog).toBeHidden()
	await expect(block).toBeHidden()
	expect(await visit('/index.php/login'), 'the address is let in again').toBe(200)
})
