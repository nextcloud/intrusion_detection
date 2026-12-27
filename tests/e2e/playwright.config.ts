/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { defineConfig, devices } from '@playwright/test'

/**
 * The browser tests need a running Nextcloud prepared by prepare.sh, see there.
 * They share its accounts and blocks, so they run one after the other.
 */
export default defineConfig({
	testDir: '.',
	outputDir: '../../build/e2e',
	workers: 1,
	forbidOnly: !!process.env.CI,
	// A test that passes only at the second try is reported as flaky
	retries: process.env.CI ? 1 : 0,
	timeout: 90_000,
	expect: { timeout: 20_000 },
	reporter: process.env.CI ? [['list'], ['github']] : 'list',
	use: {
		baseURL: process.env.E2E_BASE_URL ?? 'http://127.0.0.1:8080',
		locale: 'en-US',
		trace: 'retain-on-failure',
		screenshot: 'only-on-failure',
		testIdAttribute: 'data-test',
	},
	projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
})
