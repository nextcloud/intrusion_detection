/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import type { FirewallExport } from '../../types.ts'

import { flushPromises, mount } from '@vue/test-utils'
import { beforeEach, describe, expect, test, vi } from 'vitest'
import SectionCard from '../common/SectionCard.vue'
import FirewallExportPanel from './FirewallExportPanel.vue'
import { fetchExport } from '../../services/api.ts'

vi.mock('../../services/api.ts', async (importOriginal) => ({
	...(await importOriginal<object>()),
	fetchExport: vi.fn(),
}))

const now = Math.floor(Date.now() / 1000)
const node = (name: string, lastWriteAt: number | null, behind = false, errorText: string | null = null) => ({ name, lastWriteAt, behind, errorText })

/**
 * @param nodes - The servers that write the export
 * @param error - The latest error of any of them
 */
async function panel(nodes: FirewallExport['nodes'], error: string | null = null) {
	vi.mocked(fetchExport).mockResolvedValue({
		directory: '/var/lib/nextcloud-ids',
		active: true,
		formats: ['nft'],
		files: ['bans.nft'],
		lastWriteAt: now,
		error,
		errorText: error === null ? null : 'It is world-writable.',
		errorAt: null,
		entries: 2,
		nodes,
		configKey: 'intrusion_detection.export_dir',
		snippetsUseDirectory: true,
		exampleDirectory: '/var/lib/nextcloud-ids',
		snippets: [],
	})
	const wrapper = mount(FirewallExportPanel)
	await flushPromises()
	return wrapper
}

describe('FirewallExportPanel', () => {
	beforeEach(() => vi.clearAllMocks())

	test('does not mention servers when there is one', async () => {
		const wrapper = await panel([node('web1', now, true)])
		expect(wrapper.find('[data-test="export-nodes"]').exists()).toBe(false)
		expect(wrapper.getComponent(SectionCard).props('summary')).toBe('Writing')
	})

	test('lists the servers of a cluster', async () => {
		const wrapper = await panel([node('web1', now), node('web2', now - 60)])
		const servers = wrapper.find('[data-test="export-nodes"]')
		expect(servers.findAll('li').map((li) => li.find('code').text())).toEqual(['web1', 'web2'])
		expect(servers.text()).not.toContain('occ')
		expect(wrapper.getComponent(SectionCard).props('summary')).toBe('Writing')
	})

	test('says which server has no files or fails', async () => {
		const wrapper = await panel([node('web1', now), node('web2', null, true), node('web3', now, false, 'It is world-writable.')], 'world_writable')
		const [first, second, third] = wrapper.findAll('[data-test="export-nodes"] li')
		expect(first!.text()).not.toContain('does not run')
		expect(second!.text()).toContain('No files written yet')
		expect(second!.text()).toContain('The export does not run there')
		expect(third!.text()).toContain('It is world-writable.')
		expect(wrapper.text()).toContain('occ intrusion:export:write --if-changed')
		expect(wrapper.text()).toContain('Not on every server')
		expect(wrapper.text()).not.toContain('The files cannot be written.')
	})
})
