/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import type { Param, ParamValue } from '../types.ts'

import { APP_ID, formatDuration, formatNumber, formatValue } from './format.ts'
import { n, t } from './l10n.ts'

export interface Validation {
	/** The value in its canonical type, when valid */
	value?: ParamValue
	/** What is wrong, in plain words, when not */
	error?: string
}

/**
 * Validate a value typed into a settings field, with the same rules as the
 * server's `ParamDefinition::validate()`, so mistakes show before saving.
 * The server validates again; its answer is the one that counts.
 *
 * @param param - The setting
 * @param raw - The value from the field
 */
export function validateParam(param: Pick<Param, 'type' | 'min' | 'max' | 'choices'>, raw: unknown): Validation {
	switch (param.type) {
		case 'int':
		case 'duration':
			return validateInteger(param, raw)
		case 'float':
			return validateFloat(param, raw)
		case 'bool':
			return typeof raw === 'boolean' ? { value: raw } : { error: t(APP_ID, 'Choose on or off.') }
		case 'choice':
			return typeof raw === 'string' && param.choices.some((choice) => choice.value === raw)
				? { value: raw }
				: { error: t(APP_ID, 'Choose one of: {choices}.', { choices: param.choices.map((choice) => choice.label).join(', ') }) }
		case 'text':
			return validateText(param, raw)
		case 'string_list':
			return validateList(raw, () => true)
		case 'cidr_list':
			return validateList(raw, isCidr)
	}
	return { error: t(APP_ID, 'The value is not valid.') }
}

/**
 * @param param - The setting
 * @param raw - The value
 */
function validateInteger(param: Pick<Param, 'type' | 'min' | 'max'>, raw: unknown): Validation {
	const typed = typeof raw === 'number' ? String(raw) : String(raw ?? '').trim()
	// Digit groups as numbers are shown, e.g. "200,000" or "200 000"
	const text = /^-?\d{1,3}(?:[ ,.'’\u00a0\u202f]\d{3})+$/.test(typed) ? typed.replace(/[ ,.'’\u00a0\u202f]/g, '') : typed
	if (!/^-?\d{1,18}$/.test(text)) {
		return { error: t(APP_ID, 'Enter a whole number.') }
	}
	return checkBounds(param, Number(text))
}

/**
 * @param param - The setting
 * @param raw - The value
 */
function validateFloat(param: Pick<Param, 'type' | 'min' | 'max'>, raw: unknown): Validation {
	const text = typeof raw === 'number' ? String(raw) : String(raw ?? '').trim().replace(',', '.')
	const value = Number(text)
	if (text === '' || !Number.isFinite(value)) {
		return { error: t(APP_ID, 'Enter a number.') }
	}
	return checkBounds(param, value)
}

/**
 * @param param - The setting
 * @param value - The number
 */
function checkBounds(param: Pick<Param, 'type' | 'min' | 'max'>, value: number): Validation {
	const show = (bound: number) => param.type === 'duration' ? formatDuration(bound) : (param.type === 'int' ? formatNumber(bound) : formatValue(bound, param.type))
	if (param.min !== null && value < param.min) {
		return { error: t(APP_ID, 'Enter at least {min}.', { min: show(param.min) }) }
	}
	if (param.max !== null && value > param.max) {
		return { error: t(APP_ID, 'Enter at most {max}.', { max: show(param.max) }) }
	}
	return { value }
}

/**
 * @param param - The setting; its maximum is the most characters
 * @param raw - The value
 */
function validateText(param: Pick<Param, 'max'>, raw: unknown): Validation {
	const value = String(raw ?? '').trim()
	if (/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value)) {
		return { error: t(APP_ID, 'Enter one line of text without control characters.') }
	}
	if (param.max !== null && [...value].length > param.max) {
		return { error: n(APP_ID, 'Enter at most %n character.', 'Enter at most %n characters.', param.max) }
	}
	return { value }
}

/**
 * Lists are edited one entry per line.
 *
 * @param raw - The value: text with one entry per line, or a list
 * @param isValid - Validation of one entry
 */
function validateList(raw: unknown, isValid: (item: string) => boolean): Validation {
	const items = Array.isArray(raw) ? raw.map(String) : String(raw ?? '').split(/\r?\n|,/)
	const clean = [...new Set(items.map((item) => item.trim()).filter((item) => item !== ''))]
	for (const item of clean) {
		// eslint-disable-next-line no-control-regex
		if (item.length > 255 || /[\u0000-\u001F\u007F]/.test(item) || !isValid(item)) {
			return { error: t(APP_ID, 'This entry is not valid: {item}', { item: item.slice(0, 40) }) }
		}
	}
	return { value: clean }
}

/**
 * An IPv4 or IPv6 address, optionally with a prefix length.
 *
 * @param item - The entry
 */
export function isCidr(item: string): boolean {
	const [address = '', prefix, extra] = item.split('/')
	if (extra !== undefined || (prefix !== undefined && !/^\d{1,3}$/.test(prefix))) {
		return false
	}
	if (/^\d{1,3}(\.\d{1,3}){3}$/.test(address)) {
		return address.split('.').every((part) => Number(part) <= 255) && (prefix === undefined || Number(prefix) <= 32)
	}
	return /^[0-9a-f:.]+$/i.test(address) && address.includes(':') && (prefix === undefined || Number(prefix) <= 128)
}

/**
 * What is wrong with an address lists or reports are downloaded from or
 * sent to, before the server checks it again (it also refuses addresses in
 * the local network, which only it can tell).
 *
 * @param value - The address as typed
 */
export function httpsUrlProblem(value: string): string | null {
	const text = value.trim()
	if (text === '') {
		return t(APP_ID, 'Enter the address of the list.')
	}
	let parsed: URL
	try {
		parsed = new URL(text)
	} catch {
		return t(APP_ID, 'This is not a complete web address. It should look like https://example.org/list.txt.')
	}
	if (parsed.protocol !== 'https:') {
		return t(APP_ID, 'Only https:// addresses are allowed, so nobody on the way can change the list.')
	}
	if (parsed.username !== '' || parsed.password !== '') {
		return t(APP_ID, 'The address must not contain a user name or password.')
	}
	// eslint-disable-next-line no-control-regex
	if (text.length > 2048 || /[\u0000- \u007F]/.test(text)) {
		return t(APP_ID, 'The address is too long or contains spaces.')
	}
	return null
}

/**
 * Whether a login name has no spaces or control characters and is at most this long.
 *
 * @param value - The name as typed
 * @param maxLength - The longest name the server takes
 */
export function isLoginName(value: string, maxLength: number): boolean {
	// eslint-disable-next-line no-control-regex
	return value.length > 0 && [...value].length <= maxLength && !/[\s\u0000-\u001F\u007F]/u.test(value)
}

/**
 * What is wrong with the short name of a new list.
 *
 * @param value - The name as typed
 */
export function listIdProblem(value: string): string | null {
	if (value === '') {
		return t(APP_ID, 'Give the list a short name.')
	}
	return /^[a-z][a-z0-9_]{1,31}$/.test(value)
		? null
		: t(APP_ID, 'Start with a letter and use only lower-case letters, digits and underscores, 2 to 32 characters.')
}

/**
 * What is wrong with a pinned SHA-256 of a list; an empty value pins nothing.
 *
 * @param value - The checksum as typed
 */
export function sha256Problem(value: string): string | null {
	const trimmed = value.trim()
	return trimmed === '' || /^[0-9a-fA-F]{64}$/.test(trimmed)
		? null
		: t(APP_ID, 'A SHA-256 checksum has 64 hexadecimal characters.')
}
