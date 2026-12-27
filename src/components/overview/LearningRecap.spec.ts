/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import type { LearningRecap as Recap, RecapAccount, RecapSource } from '../../types.ts'

import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, test, vi } from 'vitest'
import { defineComponent, h } from 'vue'
import LearningRecap from './LearningRecap.vue'
import { addToAllowlist, closeLearningRecap, fetchLearningRecap, updateCheck } from '../../services/api.ts'
import { useLearningRecap } from '../../stores/overview.ts'
import { makeCheck, makeStatus } from '../../tests/fixtures.ts'

vi.mock('../../services/api.ts', async (importOriginal) => ({
	...(await importOriginal<object>()),
	fetchLearningRecap: vi.fn(),
	closeLearningRecap: vi.fn(() => Promise.resolve()),
	addToAllowlist: vi.fn(() => Promise.resolve()),
	updateCheck: vi.fn(() => Promise.resolve(makeCheck({ id: 'password_spraying' }))),
	fetchStatus: vi.fn(() => Promise.resolve(makeStatus())),
}))

/**
 * A recap of a first week with attacks, none of them from one's own people.
 *
 * @param recap - What differs
 */
function makeRecap(recap: Partial<Recap> = {}): Recap {
	return {
		live: false,
		startedAt: 1_760_000_000,
		endedAt: 1_760_604_800,
		days: 7,
		first: true,
		attempts: 2120,
		addresses: 48,
		topAttack: { checkId: 'password_spraying', name: 'Password spraying', summary: 'One password is tried against many different accounts.', attempts: 1500 },
		wouldHaveBlocked: 31,
		ownPeople: 0,
		handled: 0,
		accounts: [],
		canAllowlist: true,
		complete: true,
		...recap,
	}
}

/**
 * An account that logged in from an address that would have been blocked.
 *
 * @param uid - The account
 * @param displayName - Its name
 * @param source - What differs about the address
 */
function makeAccount(uid: string, displayName: string, source: Partial<RecapSource> = {}): RecapAccount {
	return {
		uid,
		displayName,
		handled: false,
		sources: [{
			address: '198.51.100.7',
			neverBlocked: false,
			checks: [{ checkId: 'password_spraying', name: 'Password spraying', protects: true, canObserve: true }],
			...source,
		}],
		moreSources: 0,
	}
}

describe('the recap of the learning period', () => {
	afterEach(() => {
		vi.mocked(fetchLearningRecap).mockReset()
		vi.mocked(closeLearningRecap).mockClear()
	})

	test('sums up the first week, its top attack and what would have been blocked', () => {
		const wrapper = mount(LearningRecap, { props: { recap: makeRecap() } })
		expect(wrapper.get('#overview-recap h3').text()).toBe('Learning mode is over')
		expect(wrapper.get('[data-test="recap-lead"]').text()).toBe('In your first week: 2,120 attempts from 48 addresses.')
		const figures = wrapper.get('[data-test="recap-figures"]').text()
		expect(figures).toContain('Top attack')
		expect(figures).toContain('Password spraying')
		expect(figures).toContain('One password is tried against many different accounts. Seen 1,500 times.')
		expect(figures).toContain('31')
		expect(figures).toContain('addresses would have been blocked')
		expect(wrapper.get('[data-test="recap-own-people"]').text()).toContain('None of your own people would have been blocked')
		expect(wrapper.find('[data-test="recap-incomplete"]').exists()).toBe(false)
		expect(wrapper.get('button').text()).toBe('Got it')
	})

	test('names the own people who would have been blocked', () => {
		const accounts = [makeAccount('mia', 'Mia Wagner'), makeAccount('noah', 'noah')]
		const wrapper = mount(LearningRecap, { props: { recap: makeRecap({ ownPeople: 3, accounts }) } })
		const note = wrapper.get('[data-test="recap-own-people"]')
		expect(note.text()).toContain('3 of your own people would have been blocked')
		expect(note.text()).toContain('These accounts logged in from an address the checks would have blocked.')
		const list = wrapper.get('[data-test="recap-accounts"]').text()
		expect(list).toContain('Mia Wagner')
		expect(list).toContain('(mia)')
		expect(list).toContain('and 1 more')
		const source = wrapper.get('[data-test="recap-source"]').text()
		expect(source).toContain('198.51.100.7')
		expect(source).toContain('Password spraying')
	})

	test('while learning, it says what would have been blocked so far and cannot be closed', () => {
		const wrapper = mount(LearningRecap, { props: { recap: makeRecap({ live: true }) } })
		expect(wrapper.get('#overview-recap h3').text()).toBe('What would have been blocked')
		expect(wrapper.text()).toContain('Learning mode is on')
		expect(wrapper.get('[data-test="recap-lead"]').text()).toBe('So far: 2,120 attempts from 48 addresses.')
		expect(wrapper.text()).not.toContain('Got it')
		const quiet = mount(LearningRecap, { props: { recap: makeRecap({ live: true, attempts: 0, wouldHaveBlocked: 0, topAttack: null }) } })
		expect(quiet.get('[data-test="recap-lead"]').text()).toBe('Nothing would have been blocked so far.')
	})

	test('"Only observe this check" sets the check to Observe', async () => {
		const wrapper = mount(LearningRecap, { props: { recap: makeRecap({ live: true, ownPeople: 1, accounts: [makeAccount('mia', 'Mia Wagner')] }) } })
		await wrapper.findAll('button').find((b) => b.text() === 'Only observe this check')!.trigger('click')
		await flushPromises()
		expect(updateCheck).toHaveBeenCalledWith('password_spraying', { mode: 'observe' })
	})

	test('"Never block this address" asks first, then adds the network to the allowlist', async () => {
		const accounts = [makeAccount('mia', 'Mia Wagner', { address: '2001:db8:1:2::/64' })]
		const wrapper = mount(LearningRecap, { props: { recap: makeRecap({ live: true, ownPeople: 1, accounts }) }, attachTo: document.body })
		await wrapper.findAll('button').find((b) => b.text() === 'Never block this address')!.trigger('click')
		await flushPromises()
		expect(addToAllowlist).not.toHaveBeenCalled()
		const dialog = document.body.querySelector('[role="dialog"]')!
		expect(dialog.textContent).toContain('attacks from it are not recorded')
		;[...dialog.querySelectorAll('button')].find((b) => b.textContent?.trim() === 'Never block it')!.click()
		await flushPromises()
		expect(addToAllowlist).toHaveBeenCalledWith('2001:db8:1:2::', 64, expect.any(String))
		wrapper.unmount()
	})

	test('what was taken care of has no buttons, and neither has an address without the app for the allowlist', () => {
		const handled = [{ ...makeAccount('mia', 'Mia Wagner', { neverBlocked: true }), handled: true }]
		const done = mount(LearningRecap, { props: { recap: makeRecap({ live: true, ownPeople: 1, handled: 1, accounts: handled }) } })
		expect(done.get('[data-test="recap-own-people"]').text()).toContain('You took care of everyone')
		expect(done.text()).toContain('is never blocked now')
		expect(done.findAll('button')).toHaveLength(0)

		const without = mount(LearningRecap, { props: { recap: makeRecap({ live: true, ownPeople: 1, accounts: [makeAccount('mia', 'Mia')], canAllowlist: false }) } })
		expect(without.findAll('button').map((b) => b.text())).toEqual(['Only observe this check'])
	})

	test('a quiet week has nothing to block', () => {
		const wrapper = mount(LearningRecap, { props: { recap: makeRecap({ attempts: 0, addresses: 0, topAttack: null, wouldHaveBlocked: 0 }) } })
		expect(wrapper.get('[data-test="recap-lead"]').text()).toBe('A quiet first week: nothing to block.')
		expect(wrapper.find('[data-test="recap-figures"]').exists()).toBe(false)
		expect(wrapper.find('[data-test="recap-own-people"]').exists()).toBe(false)
		expect(wrapper.text()).toContain('No check found anything it would have blocked.')
	})

	test('a later or longer learning period is not "your first week"', () => {
		const later = mount(LearningRecap, { props: { recap: makeRecap({ first: false, days: 3, attempts: 1, addresses: 1 }) } })
		expect(later.get('[data-test="recap-lead"]').text()).toBe('In 3 days of learning: 1 attempt from 1 address.')
		const longer = mount(LearningRecap, { props: { recap: makeRecap({ days: 14 }) } })
		expect(longer.get('[data-test="recap-lead"]').text()).toBe('In your first 14 days: 2,120 attempts from 48 addresses.')
		const quiet = mount(LearningRecap, { props: { recap: makeRecap({ first: false, attempts: 0, wouldHaveBlocked: 0, topAttack: null }) } })
		expect(quiet.get('[data-test="recap-lead"]').text()).toBe('A quiet learning period: nothing to block.')
	})

	test('says when the numbers can be higher', () => {
		const wrapper = mount(LearningRecap, { props: { recap: makeRecap({ complete: false }) } })
		expect(wrapper.get('[data-test="recap-incomplete"]').text()).toContain('the real numbers can be higher')
	})

	test('"Got it" closes it for good', async () => {
		vi.mocked(fetchLearningRecap).mockResolvedValue(makeRecap())
		const Host = defineComponent({
			setup() {
				const { data } = useLearningRecap()
				return () => data.value ? h(LearningRecap, { recap: data.value }) : h('p', 'closed')
			},
		})
		const wrapper = mount(Host)
		await flushPromises()
		await wrapper.get('button').trigger('click')
		await flushPromises()
		expect(closeLearningRecap).toHaveBeenCalledTimes(1)
		expect(wrapper.text()).toBe('closed')
		wrapper.unmount()
	})
})
