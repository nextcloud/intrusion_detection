/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import type { CheckRef, Traps } from '../types.ts'

import { flushPromises, mount } from '@vue/test-utils'
import { beforeEach, describe, expect, test, vi } from 'vitest'
import TrapsTab from './TrapsTab.vue'
import { fetchTraps } from '../services/api.ts'

vi.mock('@nextcloud/dialogs', () => ({ showError: vi.fn(), showSuccess: vi.fn() }))

vi.mock('../services/api.ts', async (importOriginal) => ({
	...(await importOriginal<object>()),
	fetchTraps: vi.fn(),
}))

const check = (id: string): CheckRef => ({ id, name: id, mode: { configured: 'protect', effective: 'protect', reason: null, missing: null, default: 'protect', locked: false } })

const traps: Traps = {
	decoys: [],
	decoyCheck: check('decoy_credential'),
	reservedCheck: check('reserved_name'),
	trapCheck: check('trap_url'),
	decoyCollisions: [],
	reservedNames: { names: ['root'] } as unknown as Traps['reservedNames'],
	trapPaths: {} as Traps['trapPaths'],
	limits: { labelMaxLength: 200, loginNameMaxLength: 64 },
}

const stubs = {
	BlocklistsPanel: { template: '<section data-test="blocklists" />' },
	DecoyCredentials: { template: '<section data-test="decoys" />' },
	TrapPathsCard: { template: '<section data-test="trap-paths" />' },
}

/**
 * Mount the tab with one reserved name.
 */
async function mountTab() {
	const wrapper = mount(TrapsTab, { global: { stubs } })
	await flushPromises()
	return wrapper
}

describe('the Traps and lists tab', () => {
	beforeEach(() => {
		vi.mocked(fetchTraps).mockResolvedValue(traps)
	})

	test('shows the trap paths, the reserved names, the decoys and the lists', async () => {
		const wrapper = await mountTab()
		for (const id of ['traps-paths', 'traps-reserved', 'traps-decoys', 'traps-lists']) {
			expect(wrapper.find(`#${id}`).exists(), id).toBe(true)
		}
		expect(wrapper.get('#traps-reserved [data-test="fold-summary"]').text()).toBe('1 name')
	})

	test('a check that is off is said in the line of its trap', async () => {
		vi.mocked(fetchTraps).mockResolvedValue({ ...traps, reservedCheck: { ...traps.reservedCheck, mode: { ...traps.reservedCheck.mode, configured: 'off', effective: 'off' } } })
		const wrapper = await mountTab()
		expect(wrapper.get('#traps-reserved [data-test="fold-summary"]').text()).toMatch(/^off$/i)
	})

	test('says when the decoys cannot be loaded; the lists stay', async () => {
		vi.mocked(fetchTraps).mockRejectedValue(new Error('offline'))
		const wrapper = await mountTab()
		expect(wrapper.text()).toContain('The decoys could not be loaded')
		expect(wrapper.find('[data-test="blocklists"]').exists()).toBe(true)
	})
})
