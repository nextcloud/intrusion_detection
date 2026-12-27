/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import type { AccountRestriction } from '../../types.ts'

import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, test, vi } from 'vitest'
import AccountRestrictions from './AccountRestrictions.vue'
import { endAccountRestriction } from '../../services/api.ts'

vi.mock('../../services/api.ts', async (importOriginal) => ({
	...(await importOriginal<object>()),
	endAccountRestriction: vi.fn(),
}))

const PROTECTION: AccountRestriction = {
	kind: 'protection',
	text: 'Logins with the password need extra confirmation until tomorrow.',
	action: 'End',
	question: 'End the extra protection now?',
	ending: 'Logins with the password then need no extra confirmation.',
	since: 1_790_000_000,
	until: 1_790_086_400,
	detectionId: null,
	canEnd: true,
	refusal: null,
}

/**
 * The buttons of the open dialog, which is outside the component.
 */
function dialogButtons() {
	return [...document.body.querySelectorAll<HTMLButtonElement>('[role="dialog"] button')]
}

describe('AccountRestrictions', () => {
	afterEach(() => {
		vi.mocked(endAccountRestriction).mockReset()
		document.body.innerHTML = ''
	})

	test('"End" says what ending means and acts only after the answer', async () => {
		vi.mocked(endAccountRestriction).mockResolvedValue({ ended: true, restrictions: [] })
		const wrapper = mount(AccountRestrictions, { props: { uid: 'jonas', restrictions: [PROTECTION] }, attachTo: document.body })
		expect(wrapper.text()).toContain('What applies to this account')
		expect(wrapper.text()).toContain(PROTECTION.text)

		await wrapper.get('button').trigger('click')
		await flushPromises()
		expect(document.body.textContent).toContain(PROTECTION.question)
		expect(document.body.textContent).toContain(PROTECTION.ending)
		expect(endAccountRestriction).not.toHaveBeenCalled()

		dialogButtons().find((button) => button.textContent?.trim() === 'End')!.click()
		await flushPromises()
		expect(endAccountRestriction).toHaveBeenCalledWith('jonas', 'protection')
		expect(wrapper.emitted('changed')).toHaveLength(1)
	})

	test('what the administrator may not end has the reason instead of a button', () => {
		const wrapper = mount(AccountRestrictions, { props: { uid: 'admin', restrictions: [{ ...PROTECTION, canEnd: false, refusal: 'This is your own account.' }] } })
		expect(wrapper.find('button').exists()).toBe(false)
		expect(wrapper.text()).toContain('This is your own account.')
	})

	test('a failure is shown and nothing is reloaded', async () => {
		vi.mocked(endAccountRestriction).mockRejectedValue(new Error('no'))
		const wrapper = mount(AccountRestrictions, { props: { uid: 'jonas', restrictions: [PROTECTION] }, attachTo: document.body })
		await wrapper.get('button').trigger('click')
		await flushPromises()
		dialogButtons().find((button) => button.textContent?.trim() === 'End')!.click()
		await flushPromises()
		expect(wrapper.text()).toContain('This could not be ended. Please try again.')
		expect(wrapper.emitted('changed')).toBeUndefined()
	})
})
