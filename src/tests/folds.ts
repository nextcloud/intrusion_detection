/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import type { VueWrapper } from '@vue/test-utils'

/**
 * Open every folded section, as a user would one by one.
 *
 * @param wrapper - What holds the sections
 */
export async function openFolds(wrapper: VueWrapper<any>): Promise<void> {
	for (const toggle of wrapper.findAll('[data-test="fold-toggle"][aria-expanded="false"]')) {
		await toggle.trigger('click')
	}
}
