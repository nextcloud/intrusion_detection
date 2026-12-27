/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import type { ViewerState } from '../types.ts'

import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import AdminSettings from './AdminSettings.vue'
import * as api from '../services/api.ts'
import * as account from '../services/secureAccount.ts'
import { state } from '../store.ts'
import { makeDetail, makeStatus } from '../tests/fixtures.ts'

/** What the server answers people with read-only access; every other call is refused */
const ALLOWED = ['fetchDetections', 'fetchDetection', 'fetchDailyStats', 'lookup', 'buildIncidentReport', 'downloadIncidentReport']

vi.mock('../services/api.ts', async (importOriginal) => {
	const original = await importOriginal<Record<string, unknown>>()
	return Object.fromEntries(Object.entries(original).map(([name, value]) => [name, typeof value === 'function' && /^[a-z]/.test(name) && !name.startsWith('is') && name !== 'errorMessage' ? vi.fn(() => Promise.reject(new Error('Refused: ' + name))) : value]))
})
vi.mock('../services/secureAccount.ts', async (importOriginal) => Object.fromEntries(Object.keys(await importOriginal<object>()).map((name) => [name, vi.fn(() => Promise.reject(new Error('Refused: ' + name)))])))

vi.mock('@nextcloud/initial-state', async () => {
	const { makeStatus } = await import('../tests/fixtures.ts')
	const { state, learning, last24h, activeBans } = makeStatus()
	const viewer: ViewerState = { readOnly: true, status: { state, learning, last24h, activeBans }, severities: [{ value: 'high', label: 'High' }], docUrl: '' }
	return { loadState: (_app: string, key: string, fallback: unknown) => key === 'admin' ? viewer : fallback }
})

enableAutoUnmount(afterEach)

/** The calls made to the server, by name */
const calls = () => [...Object.entries(api), ...Object.entries(account)].filter(([, value]) => vi.isMockFunction(value) && value.mock.calls.length > 0).map(([name]) => name)

describe('the page with read-only access', () => {
	beforeEach(() => {
		vi.clearAllMocks()
		Element.prototype.scrollIntoView = vi.fn()
		window.history.replaceState(null, '', '#overview')
		const detail = makeDetail()
		vi.mocked(api.fetchDetections).mockResolvedValue({ detections: [detail.detection], hasMore: false })
		vi.mocked(api.fetchDetection).mockResolvedValue(detail)
		vi.mocked(api.fetchDailyStats).mockResolvedValue({ days: [] } as never)
	})

	afterEach(() => {
		document.body.innerHTML = ''
	})

	/**
	 * Mount the page and wait for its tab, which loads when it is shown.
	 */
	async function mountPage() {
		const wrapper = mount(AdminSettings, { attachTo: document.body })
		await vi.waitFor(() => expect(wrapper.find('[data-test="status-summary"]').exists()).toBe(true), { timeout: 5000 })
		await flushPromises()
		return wrapper
	}

	test('has the Overview and Incidents tabs, says so, and has no switch', async () => {
		const wrapper = await mountPage()
		expect(wrapper.findAll('[role="tab"]').map((tab) => tab.attributes('data-tab'))).toEqual(['overview', 'incidents'])
		expect(wrapper.get('[data-test="read-only"]').text()).toBe('You have read-only access')
		expect(wrapper.find('[data-test="master-switch"]').exists()).toBe(false)
		expect(wrapper.get('[data-test="status-figures"]').text()).toContain('1,234')
	})

	test('a link to another tab stays on the Overview', async () => {
		window.history.replaceState(null, '', '#settings-privacy')
		const wrapper = await mountPage()
		expect(wrapper.get('[aria-selected="true"]').attributes('data-tab')).toBe('overview')
	})

	test('offers no action of the learning mode and tells no counts of checks', async () => {
		state.status = makeStatus({ state: 'learning' })
		const wrapper = await mountPage()
		const summary = wrapper.get('[data-test="status-summary"]')
		expect(summary.findAll('button')).toHaveLength(0)
		expect(summary.text()).not.toContain('protect')
	})

	test('explains a detection without lifting its block or securing the account, and asks the server nothing it refuses', async () => {
		const wrapper = await mountPage()
		await wrapper.get('[data-test="detection-summary"]').trigger('click')
		await flushPromises()
		await wrapper.get('[data-test="show-details"]').trigger('click')
		const narrative = wrapper.get('[data-test="detection-details"]').element.parentElement!.textContent!
		expect(narrative).toContain('Why did this happen?')
		expect(narrative).toContain('Incident report for this address')
		expect(narrative).not.toContain('Lift block')
		expect(narrative).not.toContain('Mark as reviewed')
		await wrapper.get('[data-tab="incidents"]').trigger('click')
		await vi.waitFor(() => expect(wrapper.find('[data-test="incident-new"]').exists()).toBe(true), { timeout: 5000 })
		await flushPromises()
		expect(calls().filter((name) => !ALLOWED.includes(name))).toEqual([])
	})

	test('a report about an account takes the typed name, as core does not search accounts for them', async () => {
		vi.mocked(api.buildIncidentReport).mockReturnValue(new Promise(() => {}))
		const wrapper = await mountPage()
		await wrapper.get('[data-tab="incidents"]').trigger('click')
		await vi.waitFor(() => expect(wrapper.find('[data-test="incident-new"]').exists()).toBe(true), { timeout: 5000 })
		await wrapper.get('[data-test="incident-new"]').trigger('click')
		await flushPromises()
		const form = wrapper.findAllComponents({ name: 'IncidentForm' })[0]!
		await form.get('form').trigger('submit')
		expect(form.text()).toContain('Enter an account name.')
		await form.get('input[type="text"]').setValue(' alice ')
		await form.get('form').trigger('submit')
		await flushPromises()
		expect(api.buildIncidentReport).toHaveBeenCalledWith(expect.objectContaining({ type: 'user', value: 'alice' }))
		expect(api.searchAccounts).not.toHaveBeenCalled()
	})
})
