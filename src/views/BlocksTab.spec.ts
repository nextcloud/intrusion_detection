/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import type { Ban } from '../types.ts'

import { flushPromises, mount } from '@vue/test-utils'
import { beforeEach, describe, expect, test, vi } from 'vitest'
import BlocksTab from './BlocksTab.vue'
import { fetchBans, liftBans } from '../services/api.ts'
import { openFolds } from '../tests/folds.ts'

vi.mock('@nextcloud/dialogs', () => ({ showError: vi.fn(), showSuccess: vi.fn() }))

vi.mock('../services/api.ts', async (importOriginal) => ({
	...(await importOriginal<object>()),
	fetchBans: vi.fn(),
	liftBans: vi.fn(),
}))

const stubs = {
	FirewallExportPanel: { template: '<section data-test="firewall" />' },
	SettingsGroup: { template: '<div data-test="settings-group"><slot :fill="() => []" :changed="[]" /></div>' },
	AddBanDialog: true,
	LiftBanDialog: true,
}

/**
 * Mount the tab with no blocks.
 */
async function mountTab() {
	const wrapper = mount(BlocksTab, { global: { stubs } })
	await flushPromises()
	return wrapper
}

describe('the Blocks tab', () => {
	beforeEach(() => {
		vi.mocked(fetchBans).mockResolvedValue({ bans: [], hasMore: false, activeCount: 0, limits: { minDuration: 300, maxDuration: 7776000, maxNote: 255, levelDurations: [14400, 86400, 604800] } })
	})

	test('shows the blocks and, below them, the rules, each in one line', async () => {
		const wrapper = await mountTab()
		expect(wrapper.find('#blocks-active').exists()).toBe(true)
		expect(wrapper.text()).toContain('Block an address')
		expect(wrapper.find('[data-test="firewall"]').exists()).toBe(true)
		expect(wrapper.get('#blocks-escalation').text()).toContain('How blocks escalate')
		expect(wrapper.text()).toContain('Addresses that are never blocked')
		expect(wrapper.find('[data-test="settings-group"]').exists()).toBe(false)
		await openFolds(wrapper)
		expect(wrapper.findAll('[data-test="settings-group"]')).toHaveLength(3)
	})

	test('lists each block in one row with a bare address, the time it ends and a Lift button', async () => {
		const ban = (overrides: Partial<Ban>): Ban => ({ id: '1', reference: 'K7Q2-MPXA', cidr: '203.0.113.7/32', scope: 'ip', level: 1, checkId: 'manual_block', checkName: 'Blocked by an administrator', detectionId: null, createdBy: 'admin', note: 'Scanner', createdAt: 1_760_000_000, expiresAt: 1_760_086_400, liftedAt: null, liftedBy: null, liftNote: null, active: true, ...overrides })
		vi.mocked(fetchBans).mockResolvedValue({ bans: [ban({}), ban({ id: '2', cidr: '198.51.100.0/24', scope: 'net', reference: 'AB12-CD34' })], hasMore: false, activeCount: 2, limits: { minDuration: 300, maxDuration: 7776000, maxNote: 255, levelDurations: [14400, 86400, 604800] } })
		const wrapper = await mountTab()
		const rows = wrapper.findAll('[data-test="ban-row"]')
		expect(rows).toHaveLength(2)
		expect(rows[0]!.text()).toContain('203.0.113.7')
		expect(rows[0]!.text()).not.toContain('/32')
		expect(rows[0]!.text()).toContain('Until')
		expect(rows[0]!.text()).toContain('Scanner')
		expect(rows[1]!.text()).toContain('198.51.100.0/24')
		expect(rows[1]!.text()).toContain('network')
		expect(rows.every((row) => row.find('[data-test="ban-lift"]').exists())).toBe(true)
		expect(rows[0]!.get('[data-test="ban-lift"]').attributes('aria-label')).toBe('Lift the block of 203.0.113.7')
		expect(wrapper.find('table').exists()).toBe(false)
	})

	describe('with several blocks', () => {
		const limits = { minDuration: 300, maxDuration: 7776000, maxNote: 255, levelDurations: [14400, 86400, 604800] }
		const ban = (id: string, overrides: Partial<Ban> = {}): Ban => ({ id, reference: `K7Q2-MPX${id}`, cidr: `203.0.113.${id}/32`, scope: 'ip', level: 1, checkId: 'trap_url', checkName: 'Trap URLs', detectionId: null, createdBy: null, note: null, createdAt: 1_760_000_000, expiresAt: 1_760_086_400, liftedAt: null, liftedBy: null, liftNote: null, active: true, ...overrides })

		beforeEach(() => {
			vi.mocked(fetchBans).mockReset().mockResolvedValue({ bans: [ban('1'), ban('2'), ban('3', { active: false })], hasMore: false, activeCount: 2, limits })
			vi.mocked(liftBans).mockReset()
		})

		test('the search asks the server once typing pauses', async () => {
			vi.useFakeTimers()
			const wrapper = await mountTab()
			await wrapper.get('[data-test="ban-search"] input, input[data-test="ban-search"]').setValue(' 203.0 ')
			await vi.advanceTimersByTimeAsync(500)
			expect(vi.mocked(fetchBans).mock.lastCall!.slice(0, 4)).toEqual([false, 50, 0, '203.0'])
			vi.useRealTimers()
		})

		test('selected blocks are lifted with one reason, and what failed stays in the dialog', async () => {
			const wrapper = mount(BlocksTab, { global: { stubs: { ...stubs, LiftBanDialog: false, NcDialog: { props: ['name', 'open'], template: '<form v-if="open" data-test="dialog"><h2>{{ name }}</h2><slot /></form>' } } } })
			await flushPromises()
			expect(wrapper.findAll('[data-test="ban-select"]'), 'an ended block cannot be selected').toHaveLength(2)
			expect(wrapper.find('[data-test="ban-lift-selected"]').exists()).toBe(false)
			await wrapper.get('[data-test="ban-select-all"] input, input[data-test="ban-select-all"]').setValue(true)
			await flushPromises()
			expect(wrapper.text()).toContain('2 selected')
			await wrapper.get('[data-test="ban-lift-selected"]').trigger('click')
			expect(wrapper.get('[data-test="dialog"] h2').text()).toBe('Lift 2 blocks?')

			vi.mocked(liftBans).mockResolvedValue({ lifted: [ban('1')], failed: [{ id: '2', message: 'This block could not be lifted. Please try again.' }] })
			vi.mocked(fetchBans).mockResolvedValue({ bans: [ban('2')], hasMore: false, activeCount: 1, limits })
			await wrapper.get('[data-test="dialog"] textarea').setValue('False alarm')
			await wrapper.get('[data-test="dialog"]').trigger('submit')
			await flushPromises()
			expect(liftBans).toHaveBeenCalledWith(['1', '2'], 'False alarm')
			expect(wrapper.get('[data-test="lift-partial"]').text()).toContain('1 block was lifted.')
			expect(wrapper.get('[data-test="lift-partial"]').text()).toContain('203.0.113.2: This block could not be lifted.')
			expect(wrapper.get('[data-test="dialog"] h2').text()).toBe('Lift the block of 203.0.113.2?')
		})

		test('the download follows the search and the switch, page by page', async () => {
			const blobs: Blob[] = []
			vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: (blob: Blob) => blobs.push(blob) && 'blob:x', revokeObjectURL: vi.fn() }))
			vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined)
			const wrapper = await mountTab()
			vi.mocked(fetchBans).mockReset()
				.mockResolvedValueOnce({ bans: [ban('1', { note: '=HYPERLINK("http://evil")' })], hasMore: true, activeCount: 2, limits })
				.mockResolvedValueOnce({ bans: [ban('2')], hasMore: false, activeCount: 2, limits })
			await wrapper.get('[data-test="ban-download"]').trigger('click')
			await flushPromises()
			expect(vi.mocked(fetchBans).mock.calls).toEqual([[false, 100, 0, ''], [false, 100, 100, '']])
			const lines = (await blobs[0]!.text()).split('\r\n')
			expect(lines).toHaveLength(3)
			expect(lines[1]).toContain('"203.0.113.1","K7Q2-MPX1","Trap URLs","1"')
			expect(lines[1], 'no formula').toContain('"\'=HYPERLINK(""http://evil"")"')
		})
	})
})
