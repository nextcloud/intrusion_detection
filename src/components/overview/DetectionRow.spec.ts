/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { mount } from '@vue/test-utils'
import { describe, expect, test, vi } from 'vitest'
import DetectionRow from './DetectionRow.vue'
import { makeDetail } from '../../tests/fixtures.ts'

vi.mock('../../services/api.ts', async (importOriginal) => ({
	...(await importOriginal<object>()),
	fetchDetection: vi.fn(() => new Promise(() => {})),
}))

describe('a detection in the list', () => {
	test('reads as one plain sentence, which also heads its detail', () => {
		const wrapper = mount(DetectionRow, { props: { detection: { ...makeDetail().detection, hits: 3 } } })
		expect(wrapper.get('[data-test="detection-summary"]').text()).toBe('Credential stuffing from 203.0.113.7. The address was blocked.')
		expect(wrapper.text()).toContain('seen 3 times')
		expect(wrapper.text()).not.toContain('203.0.113.0/24')
	})

	test('the second line has only what the sentence does not say', () => {
		const facts = (change: object) => mount(DetectionRow, { props: { detection: { ...makeDetail().detection, ...change } } })
			.findAll('[data-test="detection-facts"] > span').map((fact) => fact.text())
		expect(facts({})).toEqual(['medium', '14 failures', '9 accounts'])
		expect(facts({ uid: 'alice', counts: { failures: 1, accounts: 1, addresses: 3 } })).toEqual(['medium', 'account alice', '1 failure', '3 addresses'])
		expect(facts({ checkName: 'Admin change alerts', summary: 'bob was made an administrator. It was recorded.', ip: null, uid: 'bob', counts: { failures: null, accounts: null, addresses: null } })).toEqual(['medium', 'Admin change alerts'])
		expect(facts({ counts: { failures: null, accounts: null, addresses: null } })).toEqual(['medium'])
		expect(facts({ severity: 'high' }), 'a mark of its own').toEqual(['14 failures', '9 accounts'])
	})

	test('only a detection without any action has a mark; the sentence says the others', () => {
		const wrapper = mount(DetectionRow, { props: { detection: { ...makeDetail().detection, summary: 'A setting was changed. It was recorded.', outcome: 'recorded' } } })
		expect(wrapper.find('[data-test="outcome"]').exists()).toBe(false)
		const observed = mount(DetectionRow, { props: { detection: { ...makeDetail().detection, outcome: 'observed' } } })
		expect(observed.get('[data-test="outcome"]').text()).toBe('Observed')
		expect(wrapper.text()).not.toContain('Acted on')
	})

	test('the sentence is shown as text, never as markup', () => {
		const wrapper = mount(DetectionRow, { props: { detection: { ...makeDetail().detection, summary: '<b>bold</b> summary' } } })
		expect(wrapper.find('b').exists()).toBe(false)
		expect(wrapper.text()).toContain('<b>bold</b> summary')
	})

	test('falls back to the check name for a detection without a summary', () => {
		const wrapper = mount(DetectionRow, { props: { detection: { ...makeDetail().detection, summary: '' } } })
		expect(wrapper.get('[data-test="detection-summary"]').text()).toBe('Credential stuffing')
	})
})
