/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import type { ConfirmationOverview, GlobalSetting, LoginApproval } from '../../types.ts'

import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { nextTick } from 'vue'
import ConfirmationSection from './ConfirmationSection.vue'
import { approveRequest, fetchConfirmation, fetchSettings, fetchUnconfirmableAccounts, fetchWaitingLogins, rejectRequest, setConfirmationPreset, updateSettings } from '../../services/api.ts'
import { state } from '../../store.ts'
import { openFolds } from '../../tests/folds.ts'

vi.mock('@nextcloud/dialogs', () => ({ showError: vi.fn(), showSuccess: vi.fn() }))

vi.mock('../../services/api.ts', async (importOriginal) => ({
	...(await importOriginal<object>()),
	fetchConfirmation: vi.fn(),
	fetchWaitingLogins: vi.fn(),
	fetchSettings: vi.fn(),
	fetchUnconfirmableAccounts: vi.fn(),
	approveRequest: vi.fn(),
	rejectRequest: vi.fn(),
	updateSettings: vi.fn(),
	setConfirmationPreset: vi.fn(),
}))

const mounted: { unmount: () => void }[] = []

/**
 * @param name - The setting
 * @param type - Its type
 * @param value - Its value
 */
function setting(name: string, type: GlobalSetting['type'], value: GlobalSetting['value']): GlobalSetting {
	return { name, type, default: value, min: type === 'duration' ? 60 : null, max: type === 'duration' ? 86400 * 180 : null, choices: type === 'choice' ? [{ value: 'refuse', label: 'Refuse the login' }, { value: 'allow_notify', label: 'Allow it and tell the user and you' }, { value: 'allow_force_change', label: 'Allow it and require a new password' }] : [], value, label: `Label of ${name}`, help: '', unit: '', group: 'step_up' }
}

/**
 * @param overrides - Fields to change
 */
function overview(overrides: Partial<ConfirmationOverview> = {}): ConfirmationOverview {
	return {
		methods: [
			{ id: 'second_factor', name: 'Second factor', description: 'Accounts with two-factor authentication confirm with it.', state: 'on', note: null },
			{ id: 'known_device', name: 'Remembered device', description: 'A browser the user remembered.', state: 'on', note: null },
			{ id: 'email_code', name: 'Code by email', description: 'A 6-digit code.', state: 'unavailable', note: 'Nextcloud cannot send emails.' },
			{ id: 'admin_approval', name: 'Administrator approval', description: 'An administrator approves.', state: 'off', note: null },
		],
		preset: 'recommended',
		policies: [
			{ id: 'flagged_source', label: 'Login from an attacking address', why: 'The address was part of an attack.', default: 'refuse', outcome: 'refuse', setting: 'step_up_no_method_flagged_source', knownDevice: true, knownDeviceAllowed: true },
		],
		outcomes: [
			{ id: 'refuse', label: 'Refuse the login', description: 'Refused.' },
			{ id: 'allow_notify', label: 'Allow it and tell the user and you', description: 'Allowed.' },
			{ id: 'allow_force_change', label: 'Allow it and require a new password', description: 'New password.' },
		],
		users: { withoutMethod: 37, active: 200 },
		admins: { total: 3, withoutEmail: 1, withoutSecondFactor: 2, withNeither: ['bob'] },
		approvers: 3,
		adminAppPasswords: [],
		...overrides,
	}
}

const WAITING: LoginApproval[] = [
	{ id: '7', uid: 'alice', displayName: 'Alice Liddell', ip: '203.0.113.7', createdAt: 1_760_000_000, expiresAt: 1_760_001_800, canDecide: true },
	{ id: '8', uid: 'admin', displayName: 'The Admin', ip: '203.0.113.8', createdAt: 1_760_000_000, expiresAt: 1_760_001_800, canDecide: false },
]

/**
 * @param value - What the API returns
 * @param waiting - The logins that wait for an administrator
 */
async function mountTab(value = overview(), waiting = WAITING, { folded = false } = {}) {
	vi.mocked(fetchConfirmation).mockResolvedValue(value)
	vi.mocked(fetchWaitingLogins).mockResolvedValue(waiting)
	vi.mocked(fetchSettings).mockResolvedValue({ settings: state.settings, templates: state.templates })
	const wrapper = mount(ConfirmationSection, { attachTo: document.body })
	mounted.push(wrapper)
	await flushPromises()
	if (!folded) {
		await openFolds(wrapper)
	}
	return wrapper
}

describe('the login confirmation section', () => {
	beforeEach(() => {
		state.settings = [
			setting('step_up_no_method_flagged_source', 'choice', 'refuse'),
			setting('step_up_known_device_ok_for', 'string_list', ['flagged_source']),
			setting('step_up_admin_approval', 'bool', true),
			setting('known_device_enabled', 'bool', true),
		]
		state.templates = {
			confirmationTimes: 'Email codes are valid for 10 minutes.',
			knownDeviceTime: 'A remembered browser that is not used for 180 days is forgotten.',
		}
	})

	afterEach(() => {
		mounted.splice(0).forEach((wrapper) => wrapper.unmount())
		vi.mocked(fetchConfirmation).mockReset()
		vi.mocked(fetchWaitingLogins).mockReset()
		vi.mocked(fetchSettings).mockReset()
		vi.mocked(fetchUnconfirmableAccounts).mockReset()
		vi.mocked(approveRequest).mockReset()
		vi.mocked(rejectRequest).mockReset()
		vi.mocked(setConfirmationPreset).mockReset()
		vi.mocked(updateSettings).mockReset()
		document.body.innerHTML = ''
	})

	test('each topic is one line that says how it is set', async () => {
		const wrapper = await mountTab(overview(), [], { folded: true })
		const lines = wrapper.findAll('[data-test="fold-toggle"]')
		expect(lines.length).toBeGreaterThan(3)
		expect(lines.every((line) => line.attributes('aria-expanded') === 'false')).toBe(true)
		expect(lines[0]!.text()).toContain('Recommended')
		expect(wrapper.text()).toContain('37 accounts')
		for (const hidden of ['preset', 'policies', 'methods']) {
			expect(wrapper.find(`[data-test="${hidden}"]`).exists(), hidden).toBe(false)
		}
	})

	test('a login that waits for an administrator opens its section', async () => {
		const wrapper = await mountTab(overview(), WAITING, { folded: true })
		expect(wrapper.get('#settings-approvals [data-test="fold-toggle"]').attributes('aria-expanded')).toBe('true')
	})

	test('one decision, two switches and the accounts that cannot confirm', async () => {
		const wrapper = await mountTab()
		const options = wrapper.get('[data-test="preset"]').findAll('input[type="radio"]')
		expect(options.map((o) => o.attributes('value'))).toEqual(['recommended', 'refuse', 'allow'])
		expect((options[0]!.element as HTMLInputElement).checked).toBe(true)
		expect(wrapper.text()).toContain('Remember devices')
		expect(wrapper.text()).toContain('Administrators can approve logins')
		expect(wrapper.get('[data-test="users-count"]').text()).toContain('37 of 200 active accounts have no way to confirm a login')
		expect(wrapper.find('[data-test="users-without"]').exists()).toBe(true)
	})

	test('opening the tab counts the accounts again, and the text points to the choice that decides', async () => {
		const wrapper = await mountTab()
		expect(fetchConfirmation).toHaveBeenCalledTimes(1)
		expect(fetchConfirmation).toHaveBeenCalledWith(true, expect.any(AbortSignal))
		expect(wrapper.text()).toContain('your choice under "When a risky login cannot be confirmed" decides what happens')
		expect(wrapper.text()).not.toContain('the table above')
	})

	test('logins waiting for an administrator are in reach', async () => {
		const wrapper = await mountTab()
		expect(wrapper.find('#settings-approvals').exists()).toBe(true)
		expect(wrapper.get('[data-test="approvals"]').text()).toContain('Alice Liddell')
	})

	test('one choice sets the outcome of every reason', async () => {
		vi.mocked(setConfirmationPreset).mockResolvedValue({ preset: 'refuse', policies: overview().policies })
		const wrapper = await mountTab()
		await wrapper.get('input[value="refuse"]').setValue(true)
		await flushPromises()
		expect(setConfirmationPreset).toHaveBeenCalledWith('refuse')
		expect(fetchSettings).toHaveBeenCalled()
		expect((wrapper.get('input[value="refuse"]').element as HTMLInputElement).checked).toBe(true)
	})

	test('a mix set per reason is custom and leads to the reasons table', async () => {
		Element.prototype.scrollIntoView = vi.fn()
		const wrapper = await mountTab(overview({ preset: 'custom' }))
		expect(wrapper.get('[data-test="preset"]').findAll('input').some((o) => (o.element as HTMLInputElement).checked)).toBe(false)
		const note = wrapper.get('[data-test="preset-custom"]')
		expect(note.text()).toContain('Custom')
		await note.get('button').trigger('click')
		await nextTick()
		expect(wrapper.find('[data-test="policies"]').exists()).toBe(true)
		expect(Element.prototype.scrollIntoView).toHaveBeenCalled()
	})

	test('the switches save at once', async () => {
		vi.mocked(updateSettings).mockResolvedValue({ settings: [setting('known_device_enabled', 'bool', false)], templates: {} })
		const wrapper = await mountTab()
		const toggle = wrapper.findAll('input[type="checkbox"]')[0]!
		await toggle.setValue(false)
		await flushPromises()
		expect(updateSettings).toHaveBeenCalledWith({ known_device_enabled: false })
	})

	test('administrators from trusted networks only: off by default, and once on, the networks and a warning while there are none', async () => {
		state.settings.push(setting('admin_trusted_networks_only', 'bool', false), { ...setting('risky_network_office_networks', 'cidr_list', []), label: 'Trusted networks (office, VPN)', group: 'risky_network' })
		vi.mocked(updateSettings).mockResolvedValue({ settings: [...state.settings.filter((s) => s.name !== 'admin_trusted_networks_only'), setting('admin_trusted_networks_only', 'bool', true)], templates: {} })
		const wrapper = await mountTab()
		expect(wrapper.get('[data-test="admin-networks"]').text()).toContain('Administrators log in with their password from trusted networks only')
		expect(wrapper.find('[data-test="admin-networks-details"]').exists()).toBe(false)

		await wrapper.get('[data-test="admin-networks"] input').setValue(true)
		await flushPromises()
		expect(updateSettings).toHaveBeenCalledWith({ admin_trusted_networks_only: true })
		const details = wrapper.get('[data-test="admin-networks-details"]')
		expect(details.get('[data-test="admin-networks-empty"]').text()).toContain('There are no trusted networks yet, so every administrator login from anywhere needs confirmation.')
		expect(details.text()).toContain('Trusted networks (office, VPN)')
		expect(details.text()).toContain('occ config:app:set intrusion_detection admin_trusted_networks_only --value=false')

		state.settings = state.settings.map((s) => s.name === 'risky_network_office_networks' ? { ...s, value: ['192.0.2.0/24'] } : s)
		await nextTick()
		expect(wrapper.find('[data-test="admin-networks-empty"]').exists()).toBe(false)
	})

	test('app passwords from known networks only: off by default, shows who would be refused, and trusts a network', async () => {
		state.settings.push(setting('admin_app_password_networks_only', 'bool', false), { ...setting('risky_network_office_networks', 'cidr_list', ['192.0.2.0/24']), label: 'Trusted networks (office, VPN)', group: 'risky_network' })
		vi.mocked(updateSettings).mockImplementation(async (values) => ({ settings: state.settings.map((s) => s.name in values ? { ...s, value: values[s.name]! } : s), templates: {} }))
		const wrapper = await mountTab(overview({ adminAppPasswords: [{ uid: 'admin', displayName: 'The Admin', network: '203.0.113.0/24', lastUsedAt: 1_760_000_000 }] }))
		expect((wrapper.get('[data-test="admin-app-passwords"] input').element as HTMLInputElement).checked).toBe(false)
		const networks = wrapper.get('[data-test="app-password-networks"]')
		expect(networks.text()).toContain('would be refused')
		await networks.get('button').trigger('click')
		expect(networks.text()).toContain('203.0.113.0/24')
		expect(networks.text()).toContain('The Admin')

		await wrapper.get('[data-test="admin-app-passwords"] input').setValue(true)
		await flushPromises()
		expect(updateSettings).toHaveBeenCalledWith({ admin_app_password_networks_only: true })
		expect(networks.text()).toContain('are refused')
		expect(wrapper.get('[data-test="admin-networks-details"]').text()).toContain('Trusted networks (office, VPN)')

		await networks.get('button[aria-label="Trust the network 203.0.113.0/24"]').trigger('click')
		await flushPromises()
		expect(updateSettings).toHaveBeenCalledWith({ risky_network_office_networks: ['192.0.2.0/24', '203.0.113.0/24'] })
		expect(wrapper.find('[data-test="app-password-networks"]').exists()).toBe(false)
	})

	test('shows the methods in the order they are tried, with their state', async () => {
		const wrapper = await mountTab()
		const steps = wrapper.get('[data-test="methods"]').findAll('li')
		expect(steps.map((s) => s.attributes('data-method'))).toEqual(['second_factor', 'known_device', 'email_code', 'admin_approval'])
		expect(steps[2]!.text()).toContain('Not available')
		expect(steps[2]!.text()).toContain('Nextcloud cannot send emails.')
		expect(steps[3]!.text()).toContain('Off')
	})

	test('it edits the reasons in their table and says the time limits in their own cards', async () => {
		const wrapper = await mountTab()
		expect(wrapper.get('[data-test="policies"]').text()).toContain('Login from an attacking address')
		expect(wrapper.get('[data-test="confirmation-times"]').text()).toBe('Email codes are valid for 10 minutes.')
		expect(wrapper.get('[data-test="known-device-time"]').text()).toBe('A remembered browser that is not used for 180 days is forgotten.')
		const text = wrapper.text()
		expect(text).not.toContain('Label of step_up_no_method_flagged_source')
		expect(text).not.toContain('Label of step_up_known_device_ok_for')
	})

	test('counts the accounts that cannot confirm, administrators highlighted', async () => {
		const wrapper = await mountTab()
		expect(wrapper.get('[data-test="users-without"]').text()).toContain('37')
		expect(wrapper.get('[data-test="users-without"]').text()).toContain('of 200 active accounts cannot confirm a login')
		expect(wrapper.get('[data-test="admins-without"]').text()).toContain('1')
	})

	test('lists the accounts on request', async () => {
		vi.mocked(fetchUnconfirmableAccounts).mockResolvedValue([{ uid: 'carol', displayName: 'Carol', lastLogin: 1_760_000_000, groups: ['staff'], admin: false }])
		const wrapper = await mountTab()
		await wrapper.findAll('button').find((b) => b.text() === 'Show accounts')!.trigger('click')
		await flushPromises()
		expect(fetchUnconfirmableAccounts).toHaveBeenCalledWith(50, '', false, expect.any(AbortSignal))
		expect(wrapper.get('[data-test="accounts"]').text()).toContain('Carol')
		expect(wrapper.get('[data-test="accounts"]').text()).toContain('staff')
	})

	test('the next page starts after the last account shown', async () => {
		const page = Array.from({ length: 50 }, (_, i) => ({ uid: `user${String(i).padStart(2, '0')}`, displayName: `User ${i}`, lastLogin: 1_760_000_000, groups: [], admin: false }))
		vi.mocked(fetchUnconfirmableAccounts).mockResolvedValueOnce(page).mockResolvedValueOnce([])
		const wrapper = await mountTab()
		await wrapper.findAll('button').find((b) => b.text() === 'Show accounts')!.trigger('click')
		await flushPromises()
		await wrapper.findAll('button').find((b) => b.text() === 'Show more')!.trigger('click')
		await flushPromises()
		expect(fetchUnconfirmableAccounts).toHaveBeenLastCalledWith(50, 'user49', false, expect.any(AbortSignal))
	})

	test('approving a waiting login asks first, then the list is loaded again', async () => {
		vi.mocked(approveRequest).mockResolvedValue({})
		const wrapper = await mountTab()
		vi.mocked(fetchWaitingLogins).mockClear()
		const rows = wrapper.get('[data-test="approvals"]').findAll('li')
		expect(rows[1]!.text()).toContain('Your own login: another administrator decides')
		expect(rows[1]!.findAll('button')).toHaveLength(0)

		await rows[0]!.findAll('button').find((b) => b.text() === 'Approve')!.trigger('click')
		await flushPromises()
		expect(approveRequest).not.toHaveBeenCalled()
		const confirm = [...document.body.querySelectorAll('button')].find((b) => b.textContent?.trim() === 'Approve login')
		expect(confirm).toBeDefined()
		expect(document.body.textContent).toContain('Approve only if you know it is really them')
		confirm!.click()
		await flushPromises()
		expect(approveRequest).toHaveBeenCalledWith('7')
		expect(fetchWaitingLogins).toHaveBeenCalledTimes(1)
	})

	test('rejecting needs no extra question', async () => {
		vi.mocked(rejectRequest).mockResolvedValue({})
		const wrapper = await mountTab()
		await wrapper.get('[data-test="approvals"]').findAll('button').find((b) => b.text() === 'Reject')!.trigger('click')
		await flushPromises()
		expect(rejectRequest).toHaveBeenCalledWith('7')
	})

	test('says so when no login is waiting', async () => {
		const wrapper = await mountTab(overview(), [])
		expect(wrapper.text()).toContain('No login is waiting')
	})
})
