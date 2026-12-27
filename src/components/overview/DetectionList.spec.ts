/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import type { Detection, DetectionList as List } from '../../types.ts'

import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, test, vi } from 'vitest'
import DetectionList from './DetectionList.vue'
import { fetchDetections, fetchNewDetections } from '../../services/api.ts'
import { detectionFilters } from '../../store.ts'
import { makeDetail } from '../../tests/fixtures.ts'

vi.mock('../../services/api.ts', async (importOriginal) => ({
	...(await importOriginal<object>()),
	fetchDetections: vi.fn(),
	fetchNewDetections: vi.fn(),
}))

/**
 * @param id - The detection id
 * @param checkId - Its check
 */
function detection(id: number, checkId = 'credential_stuffing'): Detection {
	return { ...makeDetail().detection, id: String(id), checkId, lastSeenAt: 1_760_000_000 + id }
}

/**
 * A page of detections the test answers by hand.
 */
function later() {
	let answer!: (value: List) => void
	const promise = new Promise<List>((resolve) => {
		answer = resolve
	})
	return { promise, answer }
}

/**
 * @param wrapper - The list
 */
function ids(wrapper: ReturnType<typeof mount>): string[] {
	return wrapper.findAll('[id^="detection-"]').map((row) => row.attributes('id')!)
}

describe('DetectionList', () => {
	afterEach(() => {
		Object.assign(detectionFilters, { check: '', severity: '', user: '', address: '', mode: '' })
		vi.mocked(fetchDetections).mockReset()
		vi.mocked(fetchNewDetections).mockReset()
		vi.useRealTimers()
	})

	test('a filter change while more rows load never adds the old rows', async () => {
		const more = later()
		vi.mocked(fetchDetections)
			.mockResolvedValueOnce({ detections: [detection(1)], hasMore: true, latest: '1' })
			.mockReturnValueOnce(more.promise)
			.mockResolvedValueOnce({ detections: [detection(5, 'password_spraying')], hasMore: false, latest: '5' })
		const wrapper = mount(DetectionList, { global: { stubs: { DetectionRow: { props: ['detection'], template: '<li :id="`detection-${detection.id}`" />' } } } })
		await flushPromises()
		await wrapper.findAll('button').find((b) => b.text() === 'Show more')!.trigger('click')

		detectionFilters.check = 'password_spraying'
		await flushPromises()
		more.answer({ detections: [detection(2)], hasMore: false, latest: '5' })
		await flushPromises()
		expect(ids(wrapper)).toEqual(['detection-5'])
	})

	test('the answer for filters that were left is never shown', async () => {
		const old = later()
		vi.mocked(fetchDetections)
			.mockReturnValueOnce(old.promise)
			.mockResolvedValueOnce({ detections: [detection(5, 'password_spraying')], hasMore: false, latest: '5' })
		const wrapper = mount(DetectionList, { global: { stubs: { DetectionRow: { props: ['detection'], template: '<li :id="`detection-${detection.id}`" />' } } } })
		detectionFilters.check = 'password_spraying'
		await flushPromises()
		old.answer({ detections: [detection(1)], hasMore: false, latest: '5' })
		await flushPromises()
		expect(ids(wrapper)).toEqual(['detection-5'])
	})
	test('new detections show as a link once a minute, and move no row until it is used', async () => {
		vi.useFakeTimers()
		vi.mocked(fetchDetections).mockResolvedValue({ detections: [detection(1)], hasMore: false, latest: '7' })
		vi.mocked(fetchNewDetections).mockResolvedValue({ detections: [], hasMore: false, latest: '7' })
		const wrapper = mount(DetectionList, { attachTo: document.body, global: { stubs: { DetectionRow: { props: ['detection'], template: '<li :id="`detection-${detection.id}`" />' } } } })
		await flushPromises()
		expect(wrapper.find('[data-test="new-detections"]').exists()).toBe(false)

		vi.mocked(fetchNewDetections).mockResolvedValue({ detections: [detection(8), detection(9)], hasMore: false, latest: '9' })
		await vi.advanceTimersByTimeAsync(60_000)
		expect(vi.mocked(fetchNewDetections).mock.lastCall!.slice(0, 2)).toEqual([{ check: '', severity: '', user: '', address: '', mode: '' }, '7'])
		expect(wrapper.get('[data-test="new-detections"]').text()).toBe('2 new detections')
		expect(ids(wrapper)).toEqual(['detection-1'])

		vi.mocked(fetchDetections).mockResolvedValue({ detections: [detection(9, 'password_spraying'), detection(1)], hasMore: false, latest: '9' })
		vi.mocked(fetchNewDetections).mockResolvedValue({ detections: [], hasMore: false, latest: '9' })
		await wrapper.get('[data-test="new-detections"]').trigger('click')
		await flushPromises()
		expect(ids(wrapper)).toEqual(['detection-9', 'detection-1'])
		expect(wrapper.find('[data-test="new-detections"]').exists()).toBe(false)
		expect(document.activeElement?.textContent).toContain('Recent activity')
		wrapper.unmount()
	})

	test('"Show more" never lists a detection twice when new ones moved the pages', async () => {
		vi.mocked(fetchNewDetections).mockResolvedValue({ detections: [], hasMore: false, latest: '3' })
		vi.mocked(fetchDetections)
			.mockResolvedValueOnce({ detections: [detection(3), detection(2, 'password_spraying')], hasMore: true, latest: '3' })
			.mockResolvedValueOnce({ detections: [detection(2, 'password_spraying'), detection(1)], hasMore: false, latest: '4' })
		const wrapper = mount(DetectionList, { global: { stubs: { DetectionRow: { props: ['detection'], template: '<li :id="`detection-${detection.id}`" />' } } } })
		await flushPromises()
		await wrapper.findAll('button').find((b) => b.text() === 'Show more')!.trigger('click')
		await flushPromises()
		expect(ids(wrapper)).toEqual(['detection-3', 'detection-2', 'detection-1'])
	})
})
