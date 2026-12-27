/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { mount } from '@vue/test-utils'
import { describe, expect, test } from 'vitest'
import { h, nextTick } from 'vue'
import FoldList from './FoldList.vue'
import SectionCard from './SectionCard.vue'
import { unfold } from '../../utils/unfold.ts'

/**
 * @param props - More props of the section
 */
function mountList(props: Record<string, unknown> = {}) {
	return mount(FoldList, {
		attachTo: document.body,
		slots: {
			default: () => h(SectionCard, { heading: 'Digest email', summary: 'Weekly', id: 'digest', ...props }, {
				description: () => 'A regular summary',
				default: () => [h('input'), h(SectionCard, { heading: 'Inner' }, { default: () => 'inner text' })],
			}),
		},
	})
}

describe('sections in a fold list', () => {
	test('a section is one line with its name and value until it is opened', async () => {
		const wrapper = mountList()
		const toggle = wrapper.get('[data-test="fold-toggle"]')
		expect(toggle.text()).toContain('Digest email')
		expect(wrapper.get('[data-test="fold-summary"]').text()).toBe('Weekly')
		expect(toggle.attributes('aria-expanded')).toBe('false')
		expect(wrapper.text()).not.toContain('A regular summary')

		await toggle.trigger('click')
		expect(toggle.attributes('aria-expanded')).toBe('true')
		expect(document.getElementById(toggle.attributes('aria-controls')!)!.textContent).toContain('A regular summary')
		wrapper.unmount()
	})

	test('what was typed stays when the section is closed and opened again', async () => {
		const wrapper = mountList()
		const toggle = wrapper.get('[data-test="fold-toggle"]')
		await toggle.trigger('click')
		await wrapper.get('input').setValue('draft')
		await toggle.trigger('click')
		await toggle.trigger('click')
		expect((wrapper.get('input').element as HTMLInputElement).value).toBe('draft')
		wrapper.unmount()
	})

	test('sections within a section are parts of it, not lines of the list', async () => {
		const wrapper = mountList()
		await wrapper.get('[data-test="fold-toggle"]').trigger('click')
		expect(wrapper.findAll('[data-test="fold-toggle"]')).toHaveLength(1)
		expect(wrapper.text()).toContain('inner text')
		wrapper.unmount()
	})

	test('opens by itself when something starts to wait there', async () => {
		const wrapper = mountList({ unfolded: true })
		expect(wrapper.get('[data-test="fold-toggle"]').attributes('aria-expanded')).toBe('true')
		wrapper.unmount()
	})

	test('a link to the section, or to the group it is in, opens it', async () => {
		for (const target of ['digest', 'group']) {
			const wrapper = mount({ render: () => h('div', { id: 'group' }, h(FoldList, () => h(SectionCard, { heading: 'Digest email', id: 'digest' }, () => 'content'))) }, { attachTo: document.body })
			unfold(document.getElementById(target)!)
			await nextTick()
			expect(wrapper.get('[data-test="fold-toggle"]').attributes('aria-expanded'), target).toBe('true')
			wrapper.unmount()
		}
	})
})
