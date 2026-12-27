/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import type { MaybeRefOrGetter } from 'vue'
import type { ResourceOptions } from '../composables/useResource.ts'
import type { AccountGuide } from '../secureAccountTypes.ts'
import type { Detection, DetectionList, LearningRecap, ReviewState } from '../types.ts'

import { toValue } from 'vue'
import { invalidate, update, usePagedResource, useResource } from '../composables/useResource.ts'
import { addToAllowlist, closeLearningRecap, fetchDailyStats, fetchDetection, fetchDetections, fetchLearningRecap, fetchNewDetections, lookup, reviewDetection } from '../services/api.ts'
import { confirmPasswordReset, endAccountSessions, fetchAccountGuide, reenableAccount } from '../services/secureAccount.ts'
import { detectionFilters } from '../store.ts'

/** Detections loaded first and added by each "Show more" */
const DETECTION_PAGE = 25
/** The overview looks for new detections this often */
const NEW_POLL = 60_000
/** The incident list covers the detections of this many days */
const RECENT_DAYS = 7
/** At most this many recent detections are listed; the most the API returns */
const RECENT_LIMIT = 100

/** The most the API returns at once, for the download */
const DOWNLOAD_PAGE = 100

/**
 * The filters as the API takes them, without the period.
 */
function apiFilters() {
	const { days, ...filters } = detectionFilters
	return { filters, since: days === '' ? 0 : Math.floor(Date.now() / 1000) - Number(days) * 86400 }
}

/**
 * The key of the list for the filters.
 */
function listKey(): string {
	return 'detections:' + JSON.stringify(detectionFilters)
}

/**
 * The detections for the overview's filters, with "Show more".
 *
 * @param options - Resource options
 */
export function useDetectionList(options: ResourceOptions = {}) {
	return usePagedResource<DetectionList>(
		listKey,
		(list, signal) => {
			const { filters, since } = apiFilters()
			return fetchDetections(filters, DETECTION_PAGE, list?.detections.length ?? 0, since, signal)
		},
		(list, next) => {
			// Detections that arrived since then move the pages on, so the next page may start with some that are listed.
			const listed = new Set(list.detections.map((detection) => detection.id))
			return { ...list, detections: [...list.detections, ...next.detections.filter((detection) => !listed.has(detection.id))], hasMore: next.hasMore }
		},
		options,
	)
}

/**
 * The detections that arrived since the list was loaded and match its
 * filters, looked up about once a minute while the browser tab is visible.
 *
 * @param latest - `latest` of the list, or undefined while it loads
 */
export function useNewDetections(latest: MaybeRefOrGetter<string | undefined>) {
	return useResource(() => {
		const after = toValue(latest)
		return after === undefined ? null : `new-detections:${after}:` + JSON.stringify(detectionFilters)
	}, (signal) => fetchNewDetections(apiFilters().filters, toValue(latest)!, DETECTION_PAGE, signal), { poll: NEW_POLL })
}

/**
 * Every detection that matches the filters, page by page, for the download.
 *
 * @param max - At most this many
 */
export async function allDetections(max: number): Promise<{ detections: Detection[], cut: boolean }> {
	const { filters, since } = apiFilters()
	const found = new Map<string, Detection>()
	for (let offset = 0; offset < max; offset += DOWNLOAD_PAGE) {
		const page = await fetchDetections(filters, DOWNLOAD_PAGE, offset, since)
		page.detections.forEach((detection) => found.set(detection.id, detection))
		if (!page.hasMore) {
			return { detections: [...found.values()], cut: false }
		}
	}
	return { detections: [...found.values()], cut: true }
}

/**
 * Record what the administrator decided about a detection. Its row stays
 * where it is, also when it no longer matches the filters.
 *
 * @param id - The detection
 * @param state - The decision, or "open" to take it back
 * @param note - An optional note
 */
export async function decideDetection(id: string, state: ReviewState, note = ''): Promise<void> {
	const changed = await reviewDetection(id, state, note)
	update<DetectionList>(listKey(), (list) => ({ ...list, detections: list.detections.map((detection) => detection.id === id ? changed : detection) }))
	await invalidate('detection:' + id, 'detections:recent', 'lookup')
}

/**
 * Load the overview's detections again, with the figures that count them.
 */
export function showNewDetections(): Promise<void> {
	return invalidate('detections', 'stats', 'status')
}

/**
 * The detections of the last days, for the list of the Incidents tab.
 *
 * @param options - Resource options
 */
export function useRecentDetections(options: ResourceOptions = {}) {
	return useResource('detections:recent', (signal) => fetchDetections({}, RECENT_LIMIT, 0, Math.floor(Date.now() / 1000) - RECENT_DAYS * 86400, signal), options)
}

/**
 * The narrative of a detection. A detection seen again is a new version.
 *
 * @param id - The detection, or null while it is not shown
 * @param seen - When it was last seen, if known
 * @param options - Resource options
 */
export function useDetection(id: MaybeRefOrGetter<string | null>, seen: MaybeRefOrGetter<number | undefined>, options: ResourceOptions = {}) {
	return useResource(() => {
		const detection = toValue(id)
		const version = toValue(seen)
		return detection === null ? null : `detection:${detection}` + (version === undefined ? '' : `:${version}`)
	}, (signal) => fetchDetection(toValue(id)!, signal), options)
}

/**
 * Detections per day, for the chart.
 *
 * @param options - Resource options
 */
export function useDailyStats(options: ResourceOptions = {}) {
	return useResource('stats', (signal) => fetchDailyStats(30, signal), options)
}

/**
 * The recap of the running learning period or of the one that ended last, or null.
 *
 * @param options - Resource options
 */
export function useLearningRecap(options: ResourceOptions = {}) {
	return useResource('learning-recap', fetchLearningRecap, options)
}

/**
 * Never block an address again: it goes to Nextcloud's brute-force allowlist.
 *
 * @param address - An IPv4 address, or an IPv6 network such as "2001:db8:1:2::/64"
 * @param comment - Why it is there
 */
export async function neverBlock(address: string, comment: string): Promise<void> {
	const [ip = '', mask = '32'] = address.split('/')
	await addToAllowlist(ip, Number(mask), comment)
	await invalidate('learning-recap', 'status')
}

/**
 * Close the recap of the learning period; it is gone for this admin.
 */
export async function closeRecap(): Promise<void> {
	await closeLearningRecap()
	update<LearningRecap | null>('learning-recap', () => null)
}

/**
 * What the lookup found for a reference, an address or an account.
 *
 * @param query - What was looked up, or null for nothing
 * @param options - Resource options
 */
export function useLookup(query: MaybeRefOrGetter<string | null>, options: ResourceOptions = {}) {
	return useResource(() => {
		const q = toValue(query)
		return q === null ? null : 'lookup:' + q
	}, (signal) => lookup(toValue(query)!, signal), options)
}

/**
 * The "Secure my account" state of the account of a detection.
 *
 * @param detectionId - A detection about the account
 * @param options - Resource options
 */
export function useAccountGuide(detectionId: MaybeRefOrGetter<string>, options: ResourceOptions = {}) {
	return useResource(() => 'account-guide:' + toValue(detectionId), (signal) => fetchAccountGuide(toValue(detectionId), signal), options)
}

/**
 * @param detectionId - The detection of the lock
 */
export async function reenableLockedAccount(detectionId: string): Promise<void> {
	const guide = await reenableAccount(detectionId)
	update<AccountGuide>('account-guide:' + detectionId, () => guide)
}

/**
 * Record that the account's new password was set by the administrator.
 *
 * @param detectionId - A detection about the account
 */
export async function confirmAccountPasswordReset(detectionId: string): Promise<void> {
	const guide = await confirmPasswordReset(detectionId)
	update<AccountGuide>('account-guide:' + detectionId, () => guide)
}

/**
 * Log the account of a detection out everywhere.
 *
 * @param detectionId - A detection about the account
 */
export async function logOutAccountEverywhere(detectionId: string): Promise<void> {
	await endAccountSessions(detectionId)
}
