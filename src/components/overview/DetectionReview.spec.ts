/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { flushPromises, mount } from '@vue/test-utils'
import { beforeEach, describe, expect, test, vi } from 'vitest'
import DetectionReview from './DetectionReview.vue'
import { reviewDetection } from '../../services/api.ts'
import { makeDetail } from '../../tests/fixtures.ts'

vi.mock('../../services/api.ts', async (importOriginal) => ({
	...(await importOriginal<object>()),
	reviewDetection: vi.fn(),
}))

const stubs = { NcDialog: { props: ['name', 'open'], template: '<form v-if="open" data-test="dialog"><h2>{{ name }}</h2><slot /></form>' } }

describe('the review of a detection', () => {
	const detection = makeDetail().detection

	beforeEach(() => {
		vi.mocked(reviewDetection).mockReset().mockResolvedValue(detection)
	})

	test('a false alarm is saved with an optional note', async () => {
		const wrapper = mount(DetectionReview, { props: { detection }, global: { stubs } })
		await wrapper.get('[data-test="review-false-alarm"]').trigger('click')
		expect(wrapper.get('[data-test="dialog"]').text()).toContain('Blocks stay, and the check works as before.')
		await wrapper.get('[data-test="dialog"] input').setValue(' Our scanner ')
		await wrapper.get('[data-test="dialog"]').trigger('submit')
		await flushPromises()
		expect(reviewDetection).toHaveBeenCalledWith(detection.id, 'false_alarm', 'Our scanner')
		expect(wrapper.find('[data-test="dialog"]').exists()).toBe(false)
	})

	test('tells who decided what, and opens it again', async () => {
		const review = { state: 'reviewed', note: 'Talked to Alice', by: 'admin', at: 1_790_000_500 }
		const wrapper = mount(DetectionReview, { props: { detection: { ...detection, review } }, global: { stubs } })
		expect(wrapper.get('[data-test="review-state"]').text()).toContain('Reviewed by admin')
		expect(wrapper.get('[data-test="review-note"]').text()).toBe('Talked to Alice')
		expect(wrapper.find('[data-test="review-reviewed"]').exists()).toBe(false)
		await wrapper.get('[data-test="review-open"]').trigger('click')
		await flushPromises()
		expect(reviewDetection).toHaveBeenCalledWith(detection.id, 'open', '')
	})

	test('a review of a deleted account names nobody', () => {
		const review = { state: 'false_alarm', note: null, by: null, at: 1_790_000_500 }
		const wrapper = mount(DetectionReview, { props: { detection: { ...detection, review } }, global: { stubs } })
		expect(wrapper.get('[data-test="review-state"]').text()).toMatch(/^Marked as a false alarm(?! by)/)
	})

	test('says when it could not be saved', async () => {
		vi.mocked(reviewDetection).mockRejectedValue(new Error('down'))
		const wrapper = mount(DetectionReview, { props: { detection }, global: { stubs } })
		await wrapper.get('[data-test="review-reviewed"]').trigger('click')
		await wrapper.get('[data-test="dialog"]').trigger('submit')
		await flushPromises()
		expect(wrapper.get('[data-test="dialog"]').text()).toContain('Your decision could not be saved.')
	})
})
