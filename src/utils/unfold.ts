/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * Open the folded section a link leads to, or the one it is in. For a link
 * to a group of sections, that is its first one.
 *
 * @param element - The target of the link
 */
export function unfold(element: HTMLElement): void {
	const section = element.closest('[data-fold]') ?? element.querySelector('[data-fold]')
	section?.dispatchEvent(new CustomEvent('ids-unfold'))
}
