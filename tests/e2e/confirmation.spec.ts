/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { expect, test } from '@playwright/test'
import { Mailbox } from './mailbox.ts'
import { addAccount, basicAuth, from, logIn, randomAddress, visitorFrom } from './server.ts'

const mailbox = new Mailbox()

test.beforeAll(() => mailbox.listen(Number(process.env.E2E_SMTP_PORT ?? 2525)))
test.afterAll(() => mailbox.close())

test('a login to an attacked account needs the code from the email', async ({ browser, request }) => {
	const mia = await addAccount(request)

	await test.step('five addresses guess the password ten times', async () => {
		const addresses = Array.from({ length: 5 }, randomAddress)
		for (let i = 0; i < 10; i++) {
			const response = await request.get(`/remote.php/dav/files/${mia.name}/`, {
				headers: { ...basicAuth(mia.name, `wrong-${i}`), ...from(addresses[i % 5]!) },
			})
			expect(response.status()).toBe(401)
		}
	})

	const page = await visitorFrom(browser, randomAddress())
	await logIn(page, mia.name, mia.password)
	await expect(page).toHaveURL(/\/apps\/intrusion_detection\/verify/)

	await page.goto('/index.php/settings/user')
	await expect(page, 'nothing else opens before the confirmation').toHaveURL(/\/apps\/intrusion_detection\/verify/)

	await expect.poll(() => mailbox.codeFor(mia.email)).not.toBeNull()
	const code = mailbox.codeFor(mia.email)!
	const input = page.getByLabel('Code from the email')
	await input.fill(code === '000000' ? '111111' : '000000')
	await page.getByRole('button', { name: 'Confirm and continue' }).click()
	await expect(page.getByRole('alert')).toBeVisible()

	await input.fill(code)
	await page.getByRole('button', { name: 'Confirm and continue' }).click()
	await page.getByRole('link', { name: 'Continue to Nextcloud' }).click()
	await expect(page).toHaveURL(/\/settings\/user/)
	await page.context().close()
})
