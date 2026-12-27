/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import type { APIRequestContext, Browser, Page } from '@playwright/test'

import { expect } from '@playwright/test'

export const ADMIN = {
	name: process.env.E2E_ADMIN ?? 'admin',
	password: process.env.E2E_ADMIN_PASSWORD ?? 'admin',
}

export function basicAuth(user: string, password: string) {
	return {
		Authorization: `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}`,
	}
}

/**
 * The header that makes a request come from another address. The server trusts
 * it for requests from this machine, see prepare.sh.
 *
 * @param address The address
 */
export const from = (address: string) => ({ 'X-Forwarded-For': address })

const randomByte = () => Math.floor(Math.random() * 254) + 1

/**
 * An address of the range for benchmarks, 198.18.0.0/15. It is random, so that
 * blocks and failed logins of an earlier run do not count for it.
 */
export const randomAddress = () => `198.18.${randomByte()}.${randomByte()}`

/**
 * @param browser The browser
 * @param address The address the visitor comes from
 */
export async function visitorFrom(browser: Browser, address: string): Promise<Page> {
	const context = await browser.newContext({ extraHTTPHeaders: from(address) })
	return context.newPage()
}

/**
 * @param page The page
 * @param user The account
 * @param password Its password
 */
export async function logIn(page: Page, user: string, password: string): Promise<void> {
	await page.goto('/index.php/login')
	await page.getByLabel('Account name or email').fill(user)
	await page.getByLabel('Password', { exact: true }).fill(password)
	await page.getByRole('button', { name: 'Log in', exact: true }).click()
	await page.waitForURL((url) => !url.pathname.endsWith('/login'))
}

/**
 * Adds an account of its own for a test, so that nothing of an earlier run is
 * left in it.
 *
 * @param request The request context
 */
export async function addAccount(request: APIRequestContext) {
	const name = `mia-${Date.now().toString(36)}`
	const account = { name, password: `Quiet-Harbour-${name}`, email: `${name}@example.org` }
	const response = await request.post('/ocs/v2.php/cloud/users?format=json', {
		headers: { ...basicAuth(ADMIN.name, ADMIN.password), 'OCS-APIRequest': 'true' },
		form: { userid: account.name, password: account.password, email: account.email },
	})
	expect(response.status(), await response.text()).toBe(200)
	return account
}
