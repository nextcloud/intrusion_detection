/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * The shapes of the personal API, generated from `openapi-full.json`, and
 * the types only the page uses.
 */

import type { components } from '../types/openapi/openapi-full.ts'

type Schemas = components['schemas']

export type StatusItem = Schemas['PersonalStatusItem']
export type PersonalStatus = Schemas['PersonalStatus']
export type FailedLoginDay = Schemas['FailedLoginDay']
export type FailedLogins = Schemas['FailedLogins']
export type EmailHint = Schemas['EmailHint']
export type PersonalOverview = Schemas['PersonalOverview']
export type SecurityEvent = Schemas['PersonalDetection']

/** What Nextcloud did after the user answered "No, it was not me" about an event */
export interface DenialReceipt {
	id: string
	subject: string
	lines: string[]
	/** Until when the answer can be taken back; null when it cannot */
	undoUntil: number | null
	/** Whether this session may take it back */
	canUndo: boolean
}

/** What taking "No, it was not me" back did */
export type AnswerUndone = Schemas['AnswerUndone']

/** An answer that was taken back on this page, until its note is closed */
export interface UndoNote {
	id: string
	restored: string[]
	kept: string[]
}
export type Login = Schemas['Login']
export type SignInLabel = Login['labels'][number]
export type KnownDevice = Schemas['KnownDevice']
export type TrustedNetwork = Schemas['TrustedNetwork']
export type LoggedOutElsewhere = Schemas['LoggedOutElsewhere']
export type ActivityItem = Schemas['PersonalActivityItem']
export type PersonalActivity = Schemas['PersonalActivity']
export type StaleCredential = Schemas['StaleCredential']

export type StatusLevel = Schemas['PersonalStatus']['level']

export type Verdict = 'confirmed' | 'denied'

export type ActivityKind = Schemas['PersonalActivityItem']['kind']

/** What "Manage" has to offer */
export interface ManageSummary {
	devices: number
	networks: number
	otherBrowsers: number
}

/** What the page comes with */
export interface PersonalState {
	overview: PersonalOverview
	manage: ManageSummary
	staleCredentials: StaleCredential[]
}
