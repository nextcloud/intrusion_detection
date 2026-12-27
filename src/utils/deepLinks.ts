/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/** Where a link on the admin page leads */
export interface LinkTarget {
	tab: string
	/** A check: on the Protection tab opened with its settings, on the Overview the only one the detections are listed of */
	check: string | null
	/** The element id of a section within the tab, scrolled to, e.g. `settings-privacy` */
	section: string | null
	/** A detection to open on the Overview */
	detection: string | null
}

/** The tabs of the page */
const TABS = ['overview', 'incidents', 'blocks', 'protection', 'traps', 'settings']

/**
 * Tabs and sections the page had before, and where their content is now.
 * Emails, notifications and bookmarks still carry these links.
 */
const MOVED: Record<string, string> = {
	checks: 'protection',
	decoys: 'traps-decoys',
	'blocks-lists': 'traps-lists',
	'blocks-decoys': 'traps-decoys',
	'blocks-reserved': 'traps-reserved',
	'blocks-trap-paths': 'traps-paths',
	notifications: 'settings-notifications',
	confirmation: 'settings-confirmation',
	approvals: 'settings-approvals',
	accounts: 'settings-confirmation-accounts',
	privacy: 'settings-privacy',
	advanced: 'settings-learning',
}

const CHECK = /^[a-z][a-z0-9_]{0,63}$/
const SECTION = /^([a-z]+)-[a-z0-9-]{1,64}$/

/**
 * Resolve a link of the page, with or without "#":
 *
 * - a tab: `#protection`, `#incidents`;
 * - a section, by its element id: `#settings-privacy`, `#traps-decoys`;
 * - a check: `#protection/credential_stuffing`;
 * - a detection: `#detection-470938541726507008`;
 * - the detections of a check: `#detections/credential_stuffing`;
 * - a request for a new administrator, on the overview: `#approval-470938541726508033`;
 * - the links of the former tabs, such as `#checks/…`, `#decoys` or `#advanced`.
 *
 * @param hash - The location hash
 * @return the target, or null for a link the page does not know
 */
export function resolveLink(hash: string): LinkTarget | null {
	let link = hash.replace(/^#/, '')
	const detection = link.match(/^detection-(\d{1,20})$/)
	if (detection) {
		return { tab: 'overview', check: null, section: null, detection: detection[1]! }
	}
	if (/^approval-\d{1,20}$/.test(link)) {
		return { tab: 'overview', check: null, section: link, detection: null }
	}
	const [first = '', check = null, ...more] = link.split('/')
	link = MOVED[first] ?? first
	if (link === 'detections' && more.length === 0 && check !== null && CHECK.test(check)) {
		return { tab: 'overview', check, section: 'overview-detections', detection: null }
	}
	if (link === 'protection' && more.length === 0 && (check === null || CHECK.test(check))) {
		return { tab: 'protection', check, section: null, detection: null }
	}
	if (check !== null) {
		return null
	}
	const section = link.match(SECTION)
	const tab = section ? section[1]! : link
	if (!TABS.includes(tab)) {
		return null
	}
	return {
		tab,
		check: null,
		section: section ? link : null,
		detection: null,
	}
}
