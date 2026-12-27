/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import BlockEnd from './BlockEnd.vue'
import TranslatedText from './TranslatedText.vue'
import { formatMoment } from '../../utils/format.ts'
import { splitPlaceholders } from '../../utils/l10n.ts'

/**
 * The text as it is read, with single spaces.
 *
 * @param text - The rendered text
 */
const read = (text: string) => text.replace(/\s+/g, ' ').trim()

describe('a sentence with elements in it', () => {
	test('puts the elements where the translation wants them', () => {
		const slots = { time: '<time>now</time>', admin: '<b>alice</b>' }
		expect(read(mount(TranslatedText, { props: { text: 'created {time} by {admin}' }, slots }).text())).toBe('created now by alice')
		expect(read(mount(TranslatedText, { props: { text: 'von {admin} {time} angelegt' }, slots }).text())).toBe('von alice now angelegt')
	})

	test('never reads the translation as HTML', () => {
		const wrapper = mount(TranslatedText, { props: { text: '<img src=x> {time}' }, slots: { time: 'now' } })
		expect(wrapper.find('img').exists()).toBe(false)
		expect(wrapper.text()).toContain('<img src=x>')
	})

	test('is how every time gets into a text: nothing is glued to a time', () => {
		const templates = import.meta.glob<string>('../../**/*.vue', { eager: true, query: '?raw', import: 'default' })
		expect(Object.keys(templates).length).toBeGreaterThan(50)
		const glued = Object.entries(templates).filter(([, source]) => /\bt\([^{}]*(?:\{[^{}]*\}[^{}]*)*\) \}\}\s*<TimeStamp/.test(source))
		expect(glued.map(([file]) => file)).toEqual([])
	})

	test('leaves a placeholder nobody fills in the text', () => {
		expect(splitPlaceholders('{a} and {b}', ['b'])).toEqual([{ text: '{a}' }, { text: ' and ' }, { text: '{b}', name: 'b' }])
	})
})

describe('the end of a block', () => {
	beforeEach(() => {
		vi.useFakeTimers({ now: new Date('2026-12-30T14:32:00Z'), toFake: ['Date'] })
	})
	afterEach(() => {
		vi.useRealTimers()
	})

	const at = (iso: string) => new Date(iso).getTime() / 1000

	test('is one sentence with the clock time and how long it takes', () => {
		const wrapper = mount(BlockEnd, { props: { timestamp: at('2026-12-30T18:32:00Z') } })
		expect(read(wrapper.text())).toMatch(/^Blocked until 0?6:32\sPM \(in 4 hours\)$/)
		const row = mount(BlockEnd, { props: { timestamp: at('2026-12-30T18:32:00Z'), short: true } })
		expect(read(row.text())).toMatch(/^Until 0?6:32\sPM \(in 4 hr\.\)$/)
	})

	test('names the day unless it is today, and the year unless it is this one', () => {
		expect(formatMoment(at('2026-12-30T18:32:00Z'))).not.toContain('Dec')
		expect(formatMoment(at('2026-12-31T18:32:00Z'))).toContain('Dec 31')
		expect(formatMoment(at('2026-12-31T18:32:00Z'))).not.toContain('2026')
		expect(formatMoment(at('2027-01-03T18:32:00Z'))).toContain('Jan 3, 2027')
	})
})
