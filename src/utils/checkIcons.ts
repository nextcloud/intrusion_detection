/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { mdiAccountAlertOutline, mdiAccountCogOutline, mdiAccountKeyOutline, mdiAccountMultipleOutline, mdiBugOutline, mdiCancel, mdiCardAccountDetailsOutline, mdiCellphoneKey, mdiDevices, mdiFormTextboxPassword, mdiKeyAlertOutline, mdiKeyChainVariant, mdiLinkVariant, mdiLockReset, mdiPlaylistRemove, mdiShieldAlertOutline, mdiShieldLockOutline, mdiSignDirection, mdiSwapHorizontal, mdiWeb } from '@mdi/js'

/** What each check is about, as an icon */
const ICONS: Record<string, string> = {
	account_locked: mdiAccountAlertOutline,
	account_takeover: mdiAccountAlertOutline,
	account_under_attack: mdiAccountAlertOutline,
	admin_app_password: mdiKeyAlertOutline,
	admin_change: mdiAccountCogOutline,
	blocklist_match: mdiPlaylistRemove,
	breached_password: mdiKeyAlertOutline,
	credential_stuffing: mdiAccountMultipleOutline,
	decoy_credential: mdiKeyChainVariant,
	directory_scraping: mdiCardAccountDetailsOutline,
	injection_probe: mdiBugOutline,
	login_flow_mismatch: mdiSwapHorizontal,
	manual: mdiCancel,
	new_login: mdiDevices,
	password_spraying: mdiFormTextboxPassword,
	reserved_name: mdiAccountKeyOutline,
	reset_probing: mdiLockReset,
	risky_network: mdiWeb,
	second_factor_failed: mdiCellphoneKey,
	share_bruteforce: mdiLinkVariant,
	token_concurrent_use: mdiDevices,
	trap_url: mdiSignDirection,
}

/**
 * The icon of a check. Checks about confirming a login share one, and so do
 * checks this page does not know.
 *
 * @param checkId - The id of the check
 */
export function checkIcon(checkId: string): string {
	return ICONS[checkId] ?? (checkId.startsWith('step_up_') ? mdiShieldLockOutline : mdiShieldAlertOutline)
}

/**
 * The colour of a detection's icon: only what needs attention has one.
 *
 * @param severity - The severity of the detection
 */
export function severityTone(severity: string): 'neutral' | 'warning' | 'error' {
	return { high: 'warning' as const, critical: 'error' as const }[severity] ?? 'neutral'
}
