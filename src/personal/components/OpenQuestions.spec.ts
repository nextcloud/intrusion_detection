/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import OpenQuestions from './OpenQuestions.vue'
import { snowflake } from '../../tests/fixtures.ts'
import { activity, activityItem, NOW, overview, securityEvent } from '../../tests/personalFixtures.ts'
import { confirmEvent, fetchActivity, fetchOverview, undoDenial } from '../api.ts'
import { personal } from '../store.ts'

vi.mock('@nextcloud/dialogs', () => ({ showError: vi.fn(), showSuccess: vi.fn() }))

vi.mock('../api.ts', async (importOriginal) => ({
	...(await importOriginal<object>()),
	confirmEvent: vi.fn(),
	fetchActivity: vi.fn(),
	fetchOverview: vi.fn(),
	undoDenial: vi.fn(),
}))

enableAutoUnmount(afterEach)

describe('OpenQuestions', () => {
	beforeEach(() => {
		personal.receipts = []
		personal.closedReceipts = []
		personal.undone = []
		personal.overview = overview()
		personal.activity = null
		personal.manage = { devices: 0, networks: 0, otherBrowsers: 0 }
		vi.mocked(fetchOverview).mockResolvedValue(overview())
	})

	afterEach(() => {
		vi.mocked(confirmEvent).mockReset()
		vi.mocked(fetchActivity).mockReset()
		vi.mocked(undoDenial).mockReset()
	})

	test('after "No" shows what Nextcloud did, only that, and the way to secure the account', async () => {
		personal.activity = activity({ questions: [] })
		personal.receipts = [
			{ id: snowflake(1), subject: 'A login was not confirmed', lines: ['The suspicious session was ended.', 'Your administrators were told.'], undoUntil: null, canUndo: false },
			{ id: snowflake(2), subject: 'Someone entered your password', lines: [], undoUntil: null, canUndo: false },
		]
		const wrapper = mount(OpenQuestions)

		const first = wrapper.get(`[data-test="receipt-${snowflake(1)}"]`)
		expect(first.get('h4').text()).toBe('You said it was not you')
		expect(first.findAll('[data-test="receipt-lines"] li').map((line) => line.text())).toEqual(['The suspicious session was ended.', 'Your administrators were told.'])
		expect(first.get('[data-test="receipt-secure"]').attributes('href')).toContain('/apps/intrusion_detection/secure-account')
		const second = wrapper.get(`[data-test="receipt-${snowflake(2)}"]`)
		expect(second.find('[data-test="receipt-lines"]').exists()).toBe(false)
		expect(second.get('[data-test="receipt-nothing"]').text()).toContain('Nothing else could be ended or blocked')

		await first.get('[data-test="receipt-close"]').trigger('click')
		expect(wrapper.find(`[data-test="receipt-${snowflake(1)}"]`).exists()).toBe(false)
		await wrapper.get(`[data-test="receipt-${snowflake(2)}"] [data-test="receipt-close"]`).trigger('click')
		expect(wrapper.find('[data-test="questions"]').exists()).toBe(false)
	})

	test('lists only the questions still waiting for an answer', () => {
		personal.activity = activity({
			questions: [
				securityEvent(1, { asks: true, canConfirm: true }),
				securityEvent(2, { asks: true, verdict: 'denied', verdictAt: NOW }),
			],
		})
		const wrapper = mount(OpenQuestions)

		expect(wrapper.get('h3').text()).toBe('Was this you?')
		expect(wrapper.find(`[data-test="event-${snowflake(1)}"] [data-test="question"]`).exists()).toBe(true)
		expect(wrapper.find(`[data-test="event-${snowflake(2)}"]`).exists()).toBe(false)
	})

	test('an answered question leaves, and the timeline then has it with its answer', async () => {
		const answered = securityEvent(1, { asks: true, verdict: 'confirmed', verdictAt: NOW })
		personal.activity = activity({ questions: [securityEvent(1, { asks: true, canConfirm: true })] })
		vi.mocked(confirmEvent).mockResolvedValue(answered)
		vi.mocked(fetchActivity).mockResolvedValue(activity({ items: [activityItem({ event: answered })] }))
		const wrapper = mount(OpenQuestions)

		await wrapper.get('[data-test="confirm"]').trigger('click')
		await flushPromises()

		expect(fetchActivity).toHaveBeenCalled()
		expect(personal.activity?.questions).toEqual([])
		expect(personal.activity?.items[0].event?.verdict).toBe('confirmed')
		expect(personal.manage.networks, 'Manage now offers the trusted network').toBe(1)
		expect(wrapper.find('[data-test="questions"]').exists()).toBe(false)
	})

	test('a "No" answered in a notification is listed here and can be taken back', async () => {
		const denied = securityEvent(1, { asks: true, verdict: 'denied', verdictAt: NOW, receipt: ['The suspicious session was ended.'], undoUntil: NOW + 900, canUndo: true })
		const open = securityEvent(1, { asks: true, canConfirm: true })
		personal.activity = activity({ denials: [denied] })
		vi.mocked(undoDenial).mockResolvedValue({ event: open, restored: ['The address 203.0.113.7/32 is no longer blocked.'], kept: ['The session that was ended stays ended. Log in there again.'] })
		vi.mocked(fetchActivity).mockResolvedValue(activity({ questions: [open] }))
		const wrapper = mount(OpenQuestions)

		const receipt = wrapper.get(`[data-test="receipt-${snowflake(1)}"]`)
		expect(receipt.text()).toContain('The suspicious session was ended.')
		expect(receipt.get('[data-test="receipt-undo-note"]').text()).toMatch(/^You can take your answer back until /)
		await receipt.get('[data-test="receipt-undo"]').trigger('click')
		await flushPromises()

		expect(undoDenial).toHaveBeenCalledWith(snowflake(1))
		expect(wrapper.find(`[data-test="receipt-${snowflake(1)}"]`).exists()).toBe(false)
		const note = wrapper.get(`[data-test="undone-${snowflake(1)}"]`)
		expect(note.findAll('[data-test="restored"]').map((line) => line.text())).toEqual(['The address 203.0.113.7/32 is no longer blocked.'])
		expect(note.findAll('[data-test="kept"]').map((line) => line.text())).toEqual(['The session that was ended stays ended. Log in there again.'])
		expect(wrapper.find(`[data-test="event-${snowflake(1)}"] [data-test="deny"]`).exists(), 'The question is open again').toBe(true)
		await note.get('[data-test="undone-close"]').trigger('click')
		expect(wrapper.find(`[data-test="undone-${snowflake(1)}"]`).exists()).toBe(false)
	})

	test('says where to take an answer back when this session may not, and a closed receipt stays closed', async () => {
		personal.activity = activity({ denials: [securityEvent(1, { asks: true, verdict: 'denied', verdictAt: NOW, receipt: [], undoUntil: NOW + 900, canUndo: false })] })
		const wrapper = mount(OpenQuestions)

		expect(wrapper.find('[data-test="receipt-undo"]').exists()).toBe(false)
		expect(wrapper.get('[data-test="receipt-undo-note"]').text()).toContain('not from the session this event is about')
		await wrapper.get('[data-test="receipt-close"]').trigger('click')
		expect(wrapper.find('[data-test="questions"]').exists()).toBe(false)
	})

	test('is left out, heading and all, without open questions', () => {
		expect(mount(OpenQuestions).find('h3').exists(), 'While loading').toBe(false)
		personal.activity = activity({ items: [activityItem({ event: securityEvent(1) })] })
		expect(mount(OpenQuestions).find('[data-test="questions"]').exists()).toBe(false)
	})
})
