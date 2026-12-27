/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { mount } from '@vue/test-utils'
import { afterEach, describe, expect, test, vi } from 'vitest'
import FoundByCheck from './FoundByCheck.vue'
import { state } from '../../store.ts'
import { makeCheck } from '../../tests/fixtures.ts'

/**
 * @param id - The id of the check
 * @param detections - How often it fired
 */
function check(id: string, detections: number) {
	return makeCheck({ id, texts: { ...makeCheck().texts, name: `Name of ${id}` }, stats: { days: 7, detections, enforced: detections, observed: 0, addressesBlocked: 0 } })
}

describe('what was found, by check', () => {
	afterEach(() => {
		state.checks = []
	})

	test('the five checks that found the most, and none that found nothing', () => {
		state.checks = [check('a', 1), check('b', 0), check('c', 8), check('d', 2), check('e', 3), check('f', 4), check('g', 5)]
		const items = mount(FoundByCheck).findAll('li')
		expect(items.map((item) => item.get('a').attributes('href'))).toEqual(['#detections/c', '#detections/g', '#detections/f', '#detections/e', '#detections/d'])
		expect(items[0]!.text()).toContain('Name of c')
		expect(items[0]!.text()).toContain('8 detections')
	})

	test('a click lists the detections of the check', async () => {
		state.checks = [check('trap_url', 2)]
		const showTab = vi.fn()
		const wrapper = mount(FoundByCheck, { global: { provide: { 'ids-show-tab': showTab } } })
		await wrapper.get('a').trigger('click')
		expect(showTab).toHaveBeenCalledWith('detections/trap_url')
	})

	test('says so when nothing was found', () => {
		state.checks = [check('trap_url', 0)]
		expect(mount(FoundByCheck).text()).toBe('No check found anything.')
	})
})
